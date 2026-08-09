"""Client-visible provider configuration and public identifier detector."""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import pickle
import re
import struct
import threading
from array import array
from bisect import bisect_left
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import nullcontext
from copy import copy
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Literal

from bundleInspector.parser.eval_scope import (
    DirectEvalVarBindingAnalysis,
    analyze_sloppy_direct_eval_var_bindings,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.js_string_codec import (
    AST_SOURCE_COORDINATE_METADATA_KEY,
    AST_SOURCE_SHA256_METADATA_KEY,
    AST_STRUCTURAL_SHA256_METADATA_KEY,
    JS_STRING_CODEC_VERSION,
    MAX_AST_STRUCTURAL_DIGEST_WORK,
    authoritative_ast_source_coordinate_space,
    canonical_ast_structural_digest,
    decode_js_string_literal,
    decode_js_template_element,
    shift_decoded_source_spans,
    slice_decoded_source_spans,
)
from bundleInspector.parser.language import LanguageHint, language_hint_from_path
from bundleInspector.parser.static_intrinsics import decode_browser_atob
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.storage.models import (
    Category,
    Confidence,
    DecodedSourceSpan,
    FunctionCall,
    Identifier,
    ImportDecl,
    IntermediateRepresentation,
    Severity,
    StringLiteral,
)

_MAX_PUBLIC_MATCHES = 4096
_MAX_STATIC_AST_NODES = 100_000
_MAX_STATIC_AST_DEPTH = 192
_MAX_STATIC_CANDIDATES = 4096
_MAX_STATIC_RESOLVE_DEPTH = 24
_MAX_STATIC_RESOLVE_NODES = 256
_MAX_STATIC_CONCAT_TERMS = 250
_MAX_STATIC_CONCAT_AST_DEPTH = 2 * _MAX_STATIC_RESOLVE_NODES
_MAX_STATIC_CONCAT_PROVENANCE_NODES = min(
    _MAX_STATIC_CONCAT_AST_DEPTH,
    2 * _MAX_STATIC_CONCAT_TERMS,
)
_MAX_STATIC_VALUE_LENGTH = 16_384
_MAX_STATIC_ATOB_CANDIDATES = 4096
_MAX_STATIC_ATOB_ATTEMPT_WORK = 16_384
_MAX_STATIC_ATOB_CALLABLE_ATTEMPT_WORK = 4096
_MAX_STATIC_ATOB_TRACE_WORK = 256
_MAX_STATIC_ATOB_DEGRADED_REPLAY_WORK = 1024
_MAX_STATIC_ATOB_DEGRADED_REPLAY_TOTAL_WORK = 16_384
_MAX_STATIC_AUTHORITY_WORK = MAX_AST_STRUCTURAL_DIGEST_WORK
_MAX_SOURCE_BOUND_IR_WORK = MAX_AST_STRUCTURAL_DIGEST_WORK
_MAX_AUTHENTICATED_REPARSE_SOURCE_BYTES = 64 * 1024 * 1024
_MAX_AUTHENTICATED_REPARSE_GRAPH_WORK = 4 * MAX_AST_STRUCTURAL_DIGEST_WORK
_AUTHENTICATED_REPARSE_CACHE_VERSION = 1
_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_VERSION = 3
_MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_WORK = MAX_AST_STRUCTURAL_DIGEST_WORK
_MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_BYTES = 64 * 1024 * 1024
_AUTHENTICATED_REPARSE_CACHE_ATTRIBUTE = "_authenticated_source_reparse_cache"
_AUTHENTICATED_REPARSE_PROJECTION_CACHE_ATTRIBUTE = "_authenticated_source_reparse_projection_cache"
_AUTHENTICATED_REPARSE_LOCK_STRIPES = 64
_AUTHENTICATED_REPARSE_LOCKS = tuple(
    threading.RLock() for _ in range(_AUTHENTICATED_REPARSE_LOCK_STRIPES)
)
_MAX_SSH_BLOB_CHARS = 16_384
_MAX_DECODED_PROVENANCE_OUTPUT_SPANS = 4096
_ATOB_GLOBAL_HOSTS = frozenset({"window", "self", "globalThis"})

_LiteralKey = tuple[int, int, str]
_EffectPosition = tuple[int, int, int, int]
_CallableMethod = Literal["call", "bind", "apply"]
_CallableMethodState = Literal["native", "custom", "ambiguous"]
_CallableMethodTarget = Literal["own", "prototype", "reflect", "prototype_link"]
_ArrayVectorMethod = Literal["fill", "push", "shift"]
_ArrayVectorMethodState = Literal["absent", "native", "custom", "ambiguous"]
_StaticExecutionStatus = Literal["always", "never", "possible"]
_ARRAY_VECTOR_METHODS: tuple[_ArrayVectorMethod, ...] = ("fill", "push", "shift")
_CallableIntrinsicObject = Literal["Function", "Function.prototype", "Object", "Reflect"]
_CallableMethodEffect = tuple[
    _CallableMethodTarget,
    Literal["assign", "define", "delete", "replace"],
    _CallableMethodState,
    bool,
    bool,
    bool,
]
_AtobValueState = Literal["native", "custom", "noncallable", "ambiguous"]
_StaticAtobPrimitiveKind = Literal["undefined", "null", "boolean", "number", "string"]
_StaticAtobPrimitive = tuple[_StaticAtobPrimitiveKind, bool | float | str | None]
_AtobReceiverState = Literal["valid", "invalid", "ambiguous"]
_AtobBoundReceiverAlternative = Literal["unbound", "valid", "invalid"]
_AtobBoundReceiverAlternatives = frozenset[_AtobBoundReceiverAlternative]
_StaticAtobCfgCompletion = Literal["normal", "throw", "break", "continue", "return"]
_StaticAtobCfgCompletionTarget = int | Literal["unresolved"]
_StaticAtobCfgValueKind = Literal[
    "unknown",
    "undefined",
    "null",
    "non_null",
    "array",
    "object",
]
_AtobExecutionRegion = Literal["async", "continuation", "function", "parameters"]
_AtobPromiseSettlement = Literal["fulfilled", "rejected", "pending", "unknown"]
_AtobAsyncCompletion = Literal["normal", "return", "throw", "pending", "unknown"]
_AtobContinuationOperation = Literal["drain", "next", "return", "throw"]
_NoNormalCompletionPhase = Literal["callee", "argument", "post_arguments"]
_ATOB_UNBOUND_RECEIVER: _AtobBoundReceiverAlternatives = frozenset({"unbound"})
_ATOB_UNKNOWN_BOUND_RECEIVERS: _AtobBoundReceiverAlternatives = frozenset(
    {"unbound", "valid", "invalid"}
)
_STATIC_ATOB_CFG_UNKNOWN = object()
_STATIC_ATOB_CFG_UNDEFINED = object()
_STATIC_ATOB_CFG_AMBIENT_IDENTIFIERS = frozenset(
    {
        *_ATOB_GLOBAL_HOSTS,
        "Array",
        "Boolean",
        "Date",
        "Error",
        "EvalError",
        "Function",
        "Infinity",
        "JSON",
        "Map",
        "Math",
        "NaN",
        "Number",
        "Object",
        "Promise",
        "RangeError",
        "ReferenceError",
        "Reflect",
        "RegExp",
        "Set",
        "String",
        "Symbol",
        "SyntaxError",
        "TypeError",
        "URIError",
        "URL",
        "URLSearchParams",
        "WeakMap",
        "WeakSet",
        "WebSocket",
        "XMLHttpRequest",
        "atob",
        "btoa",
        "clearInterval",
        "clearTimeout",
        "console",
        "document",
        "eval",
        "fetch",
        "location",
        "navigator",
        "queueMicrotask",
        "setInterval",
        "setTimeout",
        "undefined",
    }
)


@dataclass(frozen=True)
class PublicConfigurationMatch:
    """One validated, bounded public-configuration span inside a string value."""

    start: int
    end: int
    value_type: str
    label: str
    value: str


@dataclass(frozen=True)
class _CallableIntrinsicResolution:
    objects: frozenset[_CallableIntrinsicObject]
    complete: bool


@dataclass(frozen=True)
class StaticStringCandidate:
    """A provably static string expression and its conservative source provenance."""

    value: str = field(repr=False)
    line: int
    column: int
    ast_node_type: str
    source_start: int
    source_end: int
    property_name: str | None
    composed: bool
    literal_keys: frozenset[_LiteralKey] = field(repr=False)
    direct_literal_keys: frozenset[_LiteralKey] = field(repr=False)
    decoded_source_spans: tuple[DecodedSourceSpan, ...] | None = field(repr=False)
    source_file_hash: str | None


@dataclass(frozen=True)
class StaticAtobCandidate:
    """A browser-atob result separated from its encoded source/redaction subject."""

    decoded_value: str = field(repr=False)
    encoded_value: str = field(repr=False)
    line: int
    column: int
    expression_range: tuple[int, int]
    result_expression_ranges: tuple[tuple[int, int], ...]
    source_start: int
    source_end: int
    composed: bool
    literal_keys: frozenset[_LiteralKey] = field(repr=False)
    decoded_source_spans: tuple[DecodedSourceSpan, ...] | None = field(repr=False)
    source_file_hash: str | None


@dataclass(frozen=True, slots=True)
class _NoNormalCompletionBarrier:
    expression_range: tuple[int, int]
    phase: _NoNormalCompletionPhase
    barrier_range: tuple[int, int] | None = None
    argument_index: int | None = None


@dataclass(frozen=True)
class PublicStaticAnalysis:
    """Cached public/static facts shared by public and secret detectors."""

    source_binding_valid: bool
    authority_valid: bool
    candidates: tuple[StaticStringCandidate, ...]
    atob_candidates: tuple[StaticAtobCandidate, ...]
    _degraded_atob_candidates: tuple[StaticAtobCandidate, ...] = field(
        repr=False,
        compare=False,
    )
    blocked_atob_expression_ranges: tuple[tuple[int, int], ...]
    _uncertain_atob_expression_ranges: tuple[tuple[int, int], ...] = field(repr=False)
    _no_normal_completion_expression_ranges: tuple[tuple[int, int], ...] = field(repr=False)
    _no_normal_completion_barriers: tuple[_NoNormalCompletionBarrier, ...] = field(repr=False)
    exact_public_expression_ranges: tuple[tuple[int, int], ...]
    suppressed_literal_keys: frozenset[_LiteralKey] = field(repr=False)
    composed_direct_literal_keys: frozenset[_LiteralKey] = field(repr=False)
    eval_source_literal_keys: frozenset[_LiteralKey] = field(repr=False)
    contextual_literal_matches: tuple[
        tuple[_LiteralKey, tuple[PublicConfigurationMatch, ...]], ...
    ] = field(repr=False)
    source_offsets_are_utf16: bool


@dataclass(frozen=True)
class SourceBoundIRView:
    """IR fields rebuilt from the currently validated parser-owned AST."""

    direct_string_literals: tuple[StringLiteral, ...] = field(repr=False)
    function_calls: tuple[FunctionCall, ...] = field(repr=False)
    identifiers: Mapping[str, tuple[Identifier, ...]] = field(repr=False)
    imports: tuple[ImportDecl, ...] = field(repr=False)
    partial: bool


@dataclass(frozen=True)
class _SourceBoundIRSignatures:
    string_literals: tuple[str | None, ...]
    function_calls: tuple[str | None, ...]
    identifiers: tuple[tuple[str, str | None], ...]
    imports: tuple[str | None, ...]
    fingerprint: str | None
    work: int
    reason: Literal["work_cap"] | None


@dataclass(frozen=True)
class _ResolvedEvalCall:
    form: Literal["direct", "indirect"]
    argument: dict[str, Any] | None = field(repr=False)


@dataclass(frozen=True)
class _AuthorityFingerprint:
    digest: str
    work: int
    reason: str | None


class _AuthenticatedReparseProjection:
    __slots__ = (
        "_candidate_ast",
        "_candidate_digest",
        "_candidate_fingerprint",
        "_exclude_root_authority_markers",
    )

    def __init__(
        self,
        candidate_ast: dict[str, Any],
        candidate_digest: str,
        candidate_fingerprint: _FastGraphFingerprint,
        *,
        exclude_root_authority_markers: bool,
    ) -> None:
        self._candidate_ast = candidate_ast
        self._candidate_digest = candidate_digest
        self._candidate_fingerprint = candidate_fingerprint
        self._exclude_root_authority_markers = exclude_root_authority_markers

    def __repr__(self) -> str:
        return "<authenticated-source-projection>"


_FastGraphFingerprintReason = Literal["work_cap", "byte_cap", "invalid_structure"]


@dataclass(frozen=True)
class _FastGraphFingerprint:
    digest: str
    work: int
    encoded_bytes: int
    reason: _FastGraphFingerprintReason | None


class _FastFingerprintByteCapError(Exception):
    def __init__(self, encoded_bytes: int) -> None:
        super().__init__("fast fingerprint byte cap exceeded")
        self.encoded_bytes = encoded_bytes


class _FastFingerprintWorkCapError(Exception):
    def __init__(self, work: int) -> None:
        super().__init__("fast fingerprint work cap exceeded")
        self.work = work


class _FastFingerprintInvalidStructureError(Exception):
    pass


class _BoundedFingerprintWriter:
    __slots__ = ("_digest", "_max_bytes", "encoded_bytes")

    def __init__(self, *, max_bytes: int) -> None:
        self._digest = hashlib.sha256()
        self._max_bytes = max_bytes
        self.encoded_bytes = 0

    def write(self, payload: bytes) -> int:
        encoded_bytes = self.encoded_bytes + len(payload)
        if encoded_bytes > self._max_bytes:
            raise _FastFingerprintByteCapError(encoded_bytes)
        self._digest.update(payload)
        self.encoded_bytes = encoded_bytes
        return len(payload)

    def hexdigest(self) -> str:
        return self._digest.hexdigest()


class _ValidatedFingerprintPickler(pickle.Pickler):
    def __init__(
        self,
        writer: _BoundedFingerprintWriter,
        *,
        max_work: int,
    ) -> None:
        super().__init__(writer, protocol=5, fix_imports=False)
        self.work = 0
        self._max_work = max_work
        self._seen_containers: set[int] = set()

    @staticmethod
    def _is_exact_builtin(value_type: type[Any]) -> bool:
        return (
            value_type is dict
            or value_type is list
            or value_type is type(None)
            or value_type is bool
            or value_type is str
            or value_type is int
            or value_type is float
        )

    def persistent_id(self, value: Any) -> None:
        value_type = type(value)
        if not (
            value_type is dict
            or value_type is list
            or value_type is type(None)
            or value_type is bool
            or value_type is str
            or value_type is int
            or value_type is float
        ):
            raise _FastFingerprintInvalidStructureError
        if value_type is float and not math.isfinite(value):
            raise _FastFingerprintInvalidStructureError

        if value_type is dict or value_type is list:
            identity = id(value)
            if identity in self._seen_containers:
                work_delta = 1
            else:
                self._seen_containers.add(identity)
                work_delta = 1 + len(value)
        else:
            work_delta = 1 + len(value) if value_type is str else 1
        self.work += work_delta
        if self.work > self._max_work:
            raise _FastFingerprintWorkCapError(self.work)
        return None

    def reducer_override(self, value: Any) -> Any:
        if not self._is_exact_builtin(type(value)):
            raise _FastFingerprintInvalidStructureError
        return NotImplemented


@dataclass(frozen=True)
class _PublicPattern:
    regex: re.Pattern[str]
    value_type: str
    label: str
    validator: Callable[[re.Match[str]], bool] | None = None


def _valid_dns_label(value: str, *, minimum: int = 1) -> bool:
    return (
        minimum <= len(value) <= 63
        and value[0].isalnum()
        and value[-1].isalnum()
        and all(char.isdigit() or "a" <= char <= "z" or char == "-" for char in value)
    )


def _validate_google_oauth(match: re.Match[str]) -> bool:
    local = match.group("google_local")
    prefix, separator, suffix = local.partition("-")
    return (
        bool(separator)
        and prefix.isdigit()
        and bool(suffix)
        and len(local) <= 63
        and _valid_dns_label(local.lower())
    )


def _validate_auth0(match: re.Match[str]) -> bool:
    return _valid_dns_label(match.group("auth0_tenant"), minimum=3)


def _validate_firebase(match: re.Match[str]) -> bool:
    return _valid_dns_label(match.group("firebase_name"))


def _read_ssh_string(payload: bytes, offset: int) -> tuple[bytes, int] | None:
    if offset + 4 > len(payload):
        return None
    length = struct.unpack(">I", payload[offset : offset + 4])[0]
    offset += 4
    end = offset + length
    if length > _MAX_STATIC_VALUE_LENGTH or end > len(payload):
        return None
    return payload[offset:end], end


def _read_all_ssh_strings(payload: bytes, offset: int, *, limit: int = 8) -> list[bytes] | None:
    fields: list[bytes] = []
    while offset < len(payload):
        if len(fields) >= limit:
            return None
        parsed = _read_ssh_string(payload, offset)
        if parsed is None:
            return None
        value, offset = parsed
        fields.append(value)
    return fields


def _validate_ssh_public_key(match: re.Match[str]) -> bool:
    algorithm = match.group("ssh_algorithm")
    blob = match.group("ssh_blob")
    if len(blob) > _MAX_SSH_BLOB_CHARS:
        return False
    try:
        payload = base64.b64decode(blob, validate=True)
    except (binascii.Error, ValueError):
        return False
    if base64.b64encode(payload).decode("ascii").rstrip("=") != blob.rstrip("="):
        return False

    parsed_algorithm = _read_ssh_string(payload, 0)
    if parsed_algorithm is None:
        return False
    embedded, offset = parsed_algorithm
    try:
        embedded_algorithm = embedded.decode("ascii")
    except UnicodeDecodeError:
        return False
    if embedded_algorithm != algorithm or offset >= len(payload):
        return False

    if "-cert-v01@openssh.com" in algorithm:
        # Certificate blobs contain typed integers as well as SSH strings. Requiring a bounded
        # nonce-bearing payload plus the exact embedded algorithm rejects truncated/base64-only
        # lookalikes without mis-parsing the certificate wire format as a plain public key.
        nonce = _read_ssh_string(payload, offset)
        return nonce is not None and len(nonce[0]) > 0 and nonce[1] + 16 <= len(payload)

    fields = _read_all_ssh_strings(payload, offset)
    if fields is None:
        return False
    if algorithm == "ssh-rsa":
        return len(fields) == 2 and 1 <= len(fields[0]) <= 8 and len(fields[1]) >= 64
    if algorithm == "ssh-dss":
        return len(fields) == 4 and all(len(field) >= 16 for field in fields)
    if algorithm == "ssh-ed25519":
        return len(fields) == 1 and len(fields[0]) == 32
    if algorithm.startswith("ecdsa-sha2-"):
        curve = algorithm.removeprefix("ecdsa-sha2-")
        point_lengths = {"nistp256": 65, "nistp384": 97, "nistp521": 133}
        return (
            len(fields) == 2
            and fields[0] == curve.encode("ascii")
            and len(fields[1]) == point_lengths.get(curve)
            and fields[1].startswith(b"\x04")
        )
    if algorithm == "sk-ssh-ed25519@openssh.com":
        return len(fields) == 2 and len(fields[0]) == 32 and bool(fields[1])
    if algorithm == "sk-ecdsa-sha2-nistp256@openssh.com":
        return (
            len(fields) == 3
            and fields[0] == b"nistp256"
            and len(fields[1]) == 65
            and fields[1].startswith(b"\x04")
            and bool(fields[2])
        )
    return False


_DNS_LABEL_PATTERN = r"[a-z0-9][a-z0-9-]{0,62}"
_AUTH0_LOCALITY_PATTERN = r"(?:au|ca|eu(?:-2)?|jp|uk|us(?:-[345])?)"
_SSH_ALGORITHMS = (
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "ssh-ed25519-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
    "ssh-dss-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "sk-ssh-ed25519@openssh.com",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-ed25519",
    "ssh-rsa",
    "ssh-dss",
)
_SSH_ALGORITHM_PATTERN = (
    "(?:"
    + "|".join(re.escape(value) for value in sorted(_SSH_ALGORITHMS, key=len, reverse=True))
    + ")"
)

_PUBLIC_PATTERNS: tuple[_PublicPattern, ...] = (
    _PublicPattern(
        re.compile(
            r"(?<![0-9A-Za-z_.-])"
            r"(?P<value>(?P<google_local>[0-9]{1,32}-[0-9A-Za-z-]{1,63})"
            r"\.apps\.googleusercontent\.com)"
            r"(?![0-9A-Za-z_.-])"
        ),
        "google_oauth_client",
        "Google OAuth client identifier",
        _validate_google_oauth,
    ),
    _PublicPattern(
        re.compile(
            r"(?<![0-9A-Za-z_-])"
            r"(?P<value>pk_(?:live|test)_[0-9A-Za-z]{24,128})"
            r"(?![0-9A-Za-z_-])"
        ),
        "stripe_publishable_key",
        "Stripe publishable key",
    ),
    _PublicPattern(
        re.compile(r"(?<![0-9A-Za-z_])(?P<value>SK[0-9a-fA-F]{32})(?![0-9A-Za-z_])"),
        "twilio_api_key_sid",
        "Twilio API-key SID",
    ),
    _PublicPattern(
        re.compile(r"(?<![0-9A-Za-z_])(?P<value>AC[0-9a-fA-F]{32})(?![0-9A-Za-z_])"),
        "twilio_account_sid",
        "Twilio account SID",
    ),
    _PublicPattern(
        re.compile(
            r"(?<![0-9A-Za-z_.-])"
            rf"(?P<value>(?P<firebase_name>{_DNS_LABEL_PATTERN})\.firebaseio\.com)"
            r"(?![0-9A-Za-z_.-])"
        ),
        "firebase_database_url",
        "Firebase database host",
        _validate_firebase,
    ),
    _PublicPattern(
        re.compile(
            r"(?<![0-9A-Za-z_.-])"
            rf"(?P<value>(?P<firebase_name>{_DNS_LABEL_PATTERN})\."
            r"(?:europe-west1|asia-southeast1)\.firebasedatabase\.app)"
            r"(?![0-9A-Za-z_.-])"
        ),
        "firebase_database_url",
        "Firebase regional database host",
        _validate_firebase,
    ),
    _PublicPattern(
        re.compile(
            r"(?<![0-9A-Za-z_.-])"
            rf"(?P<value>(?P<firebase_name>{_DNS_LABEL_PATTERN})\.firebasestorage\.app)"
            r"(?![0-9A-Za-z_.-])"
        ),
        "firebase_storage_url",
        "Firebase storage bucket",
        _validate_firebase,
    ),
    _PublicPattern(
        re.compile(r"(?<![0-9A-Za-z_-])(?P<value>NRJS-[a-f0-9]{19})(?![0-9A-Za-z_-])"),
        "newrelic_browser_key",
        "New Relic browser key",
    ),
    _PublicPattern(
        re.compile(
            r"(?<![0-9A-Za-z_.-])"
            r"(?P<value>https://[a-fA-F0-9]{32}@o[0-9]{1,20}\."
            r"ingest(?:\.(?:us|de))?\.sentry\.io/[0-9]{1,20})"
            r"(?![0-9A-Za-z_.-])"
        ),
        "sentry_dsn",
        "Sentry client DSN",
    ),
    _PublicPattern(
        re.compile(
            r"(?<![0-9A-Za-z_.-])"
            rf"(?P<value>(?P<auth0_tenant>{_DNS_LABEL_PATTERN})"
            rf"(?:\.(?:{_AUTH0_LOCALITY_PATTERN}))?\.auth0\.com)"
            r"(?![0-9A-Za-z_.-])"
        ),
        "auth0_domain",
        "Auth0 tenant domain",
        _validate_auth0,
    ),
    _PublicPattern(
        re.compile(
            r"(?<![0-9A-Za-z@._-])"
            rf"(?P<value>(?P<ssh_algorithm>{_SSH_ALGORITHM_PATTERN})[ \t]+"
            rf"(?P<ssh_blob>[0-9A-Za-z+/]{{16,{_MAX_SSH_BLOB_CHARS}}}={{0,2}}))"
            r"(?![0-9A-Za-z+/=])"
        ),
        "ssh_public_key",
        "SSH public key",
        _validate_ssh_public_key,
    ),
)

_LEGACY_STORAGE_PATTERN = re.compile(
    r"(?<![0-9A-Za-z_.-])"
    rf"(?P<value>(?P<firebase_name>{_DNS_LABEL_PATTERN})\.appspot\.com)"
    r"(?![0-9A-Za-z_.-])"
)
_GS_LEGACY_STORAGE_PATTERN = re.compile(
    rf"(?<![0-9A-Za-z_.-])gs://(?P<value>(?P<firebase_name>{_DNS_LABEL_PATTERN})"
    r"\.appspot\.com)(?![0-9A-Za-z_.-])"
)

_RESIDUAL_SPLIT_RE = re.compile(r"[\s,;|:\[\](){}<>\"'`]+")
_RESIDUAL_LEFT_TRIM = " \t\r\n,;|:[](){}<>\"'`="
_RESIDUAL_RIGHT_TRIM = " \t\r\n,;|:[](){}<>\"'`"


def _normalize_residual_token(
    value: str,
    start: int,
    end: int,
) -> tuple[str, int] | None:
    raw_token = value[start:end]
    if not raw_token:
        return None
    token = raw_token.lstrip(_RESIDUAL_LEFT_TRIM).rstrip(_RESIDUAL_RIGHT_TRIM)
    if not token:
        return None
    leading = len(raw_token) - len(raw_token.lstrip(_RESIDUAL_LEFT_TRIM))
    return token, start + leading


def iter_public_configuration_matches(
    value: str,
    *,
    allow_legacy_storage: bool = False,
    context: AnalysisContext | None = None,
) -> tuple[PublicConfigurationMatch, ...]:
    """Return every validated public span using closed provider grammars."""
    matches: list[PublicConfigurationMatch] = []
    match_cap_hit = False
    for definition in _PUBLIC_PATTERNS:
        for match in definition.regex.finditer(value):
            if definition.validator is not None and not definition.validator(match):
                continue
            start, end = match.span("value")
            matches.append(
                PublicConfigurationMatch(
                    start=start,
                    end=end,
                    value_type=definition.value_type,
                    label=definition.label,
                    value=value[start:end],
                )
            )
            if len(matches) >= _MAX_PUBLIC_MATCHES:
                match_cap_hit = True
                break
        if len(matches) >= _MAX_PUBLIC_MATCHES:
            break

    storage_patterns = [_GS_LEGACY_STORAGE_PATTERN]
    if allow_legacy_storage:
        storage_patterns.append(_LEGACY_STORAGE_PATTERN)
    for pattern in storage_patterns:
        if len(matches) >= _MAX_PUBLIC_MATCHES:
            break
        for match in pattern.finditer(value):
            if not _validate_firebase(match):
                continue
            start, end = match.span("value")
            matches.append(
                PublicConfigurationMatch(
                    start=start,
                    end=end,
                    value_type="firebase_storage_url",
                    label="Firebase legacy storage bucket",
                    value=value[start:end],
                )
            )
            if len(matches) >= _MAX_PUBLIC_MATCHES:
                match_cap_hit = True
                break

    if match_cap_hit:
        _record_public_incomplete(
            context,
            phase="provider_match",
            reason="public_match_cap",
            limit=_MAX_PUBLIC_MATCHES,
        )

    unique: list[PublicConfigurationMatch] = []
    seen: set[tuple[int, int, str]] = set()
    for item in sorted(matches, key=lambda found: (found.start, found.end, found.value_type)):
        key = (item.start, item.end, item.value_type)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return tuple(unique)


def residuals_after_spans(
    value: str,
    spans: Iterator[tuple[int, int]] | tuple[tuple[int, int], ...] | list[tuple[int, int]],
    *,
    minimum_length: int = 1,
    maximum_count: int | None = None,
    on_limit: Callable[[], None] | None = None,
) -> tuple[tuple[str, int], ...]:
    """Subtract exact spans and return independently evaluable residuals with exact offsets."""
    minimum_length = max(1, minimum_length)
    normalized = sorted(
        (max(0, start), min(len(value), end))
        for start, end in spans
        if 0 <= start < end <= len(value)
    )
    if not normalized:
        return ((value, 0),) if len(value) >= minimum_length else ()

    merged: list[tuple[int, int]] = []
    for start, end in normalized:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
        else:
            merged.append((start, end))

    residuals: list[tuple[str, int]] = []
    cursor = 0
    for start, end in (*merged, (len(value), len(value))):
        token_start = cursor
        for separator in _RESIDUAL_SPLIT_RE.finditer(value, cursor, start):
            token = _normalize_residual_token(
                value,
                token_start,
                separator.start(),
            )
            if token is not None and len(token[0]) >= minimum_length:
                if maximum_count is not None and len(residuals) >= maximum_count:
                    if on_limit is not None:
                        on_limit()
                    return tuple(residuals)
                residuals.append(token)
            token_start = separator.end()
        token = _normalize_residual_token(
            value,
            token_start,
            start,
        )
        if token is not None and len(token[0]) >= minimum_length:
            if maximum_count is not None and len(residuals) >= maximum_count:
                if on_limit is not None:
                    on_limit()
                return tuple(residuals)
            residuals.append(token)
        cursor = end
    return tuple(residuals)


def public_configuration_residuals(
    value: str,
    matches: tuple[PublicConfigurationMatch, ...] | None = None,
) -> tuple[tuple[str, int], ...]:
    """Return non-public residual tokens without hiding colocated opaque values."""
    public_matches = matches if matches is not None else iter_public_configuration_matches(value)
    return residuals_after_spans(value, [(match.start, match.end) for match in public_matches])


def _record_public_incomplete(
    context: AnalysisContext | None,
    *,
    phase: str,
    reason: str,
    limit: int | None,
    work: int | None = None,
) -> None:
    if context is None:
        return
    event: dict[str, object] = {
        "component": "public_config_detector",
        "rule_id": "public-config-detector",
        "phase": phase,
        "reason": reason,
        "partial_results": True,
    }
    if limit is not None:
        event["limit"] = limit
    if work is not None:
        event["work"] = work
    events = context.metadata.setdefault("analysis_incomplete", [])
    if isinstance(events, list) and event not in events:
        events.append(event)


@dataclass(eq=False)
class _Scope:
    parent: _Scope | None
    kind: str
    bindings: dict[str, _Binding] = field(default_factory=dict)
    dynamic_object_environment: bool = False


@dataclass(eq=False)
class _Binding:
    kind: str
    init: dict[str, Any] | None
    scope: _Scope
    declaration_start: int
    declaration_node: dict[str, Any] | None = field(default=None, repr=False)
    mutable: bool = False
    function_scope: _Scope | None = None
    class_node: dict[str, Any] | None = None
    writes: list[tuple[_Scope, _EffectPosition]] = field(default_factory=list)
    write_nodes: list[dict[str, Any]] = field(default_factory=list)
    write_positions_by_scope: dict[int, tuple[_EffectPosition, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class _ResolvedString:
    value: str
    literal_keys: frozenset[_LiteralKey]
    decoded_source_spans: tuple[DecodedSourceSpan, ...] | None


@dataclass(eq=False)
class _ArgumentProjection:
    node: dict[str, Any]
    scope: _Scope
    frame: _AtobInvocationFrame | None
    member_projections: tuple[tuple[str, _ArgumentProjection], ...] = field(
        default=(),
        repr=False,
    )


@dataclass(frozen=True)
class _ResolvedBuiltinMethod:
    owner: Literal["Object", "Reflect"]
    method: str
    acquisition_node: dict[str, Any]
    acquisition_scope: _Scope
    acquisition_frame: _AtobInvocationFrame | None


@dataclass(eq=False)
class _AtobInvocationFrame:
    execution_scope: _Scope
    caller_frame: _AtobInvocationFrame | None
    call_node: dict[str, Any]
    call_scope: _Scope
    depth: int
    result_expression_range: tuple[int, int]
    publishes_return_value: bool = True
    lexical_capture_frame: _AtobInvocationFrame | None = None
    parameter_projections: dict[int, _ArgumentProjection] = field(default_factory=dict)
    active_default_ids: set[int] = field(default_factory=set)
    execution_region: _AtobExecutionRegion = "function"
    parameter_node_ids: set[int] = field(default_factory=set)
    parameter_execution_node_ids: set[int] = field(default_factory=set)
    parameter_definitely_abrupt: bool = False
    parameter_abrupt_range: tuple[int, int] | None = None
    parameter_plan_identity: tuple[tuple[int, int], ...] = ()
    execution_node_ids: frozenset[int] | None = field(default=None, repr=False)
    async_completion: _AtobAsyncCompletion | None = None
    async_completion_projection: _ArgumentProjection | None = field(
        default=None,
        repr=False,
    )
    continuation_operation: _AtobContinuationOperation | None = None
    continuation_transition_index: int | None = None


@dataclass(frozen=True)
class _AtobContinuationTransition:
    """One source-authenticated iterator transition retained only during analysis."""

    target_scope: _Scope = field(repr=False)
    creation_call: dict[str, Any] = field(repr=False)
    arguments: tuple[_ArgumentProjection, ...] = field(repr=False)
    operation: _AtobContinuationOperation
    transition_index: int
    iterator_identity: tuple[Any, ...] = field(repr=False)
    async_iterator: bool


@dataclass(frozen=True)
class _AtobPromiseProjection:
    """Exact, analysis-local Promise settlement and projected value/reason."""

    settlement: _AtobPromiseSettlement
    projection: _ArgumentProjection | None = field(default=None, repr=False)
    identity: tuple[Any, ...] = field(default=(), repr=False)


@dataclass(eq=False)
class _AtobAsyncExecution:
    """One exact async execution path retained only while constructing rooted frames."""

    completion: _AtobAsyncCompletion
    projection: _ArgumentProjection | None = field(default=None, repr=False)
    execution_node_ids: set[int] = field(default_factory=set, repr=False)


@dataclass(frozen=True)
class _AtobCallShape:
    argument: dict[str, Any] = field(repr=False)
    argument_scope: _Scope = field(repr=False)
    argument_frame: _AtobInvocationFrame | None = field(repr=False)
    intrinsic_callee: dict[str, Any] = field(repr=False)
    capture_frame: _AtobInvocationFrame | None = field(repr=False)


@dataclass(frozen=True)
class _CapturedAtobMethod:
    method: _CallableMethod
    intrinsic_callee: dict[str, Any] = field(repr=False)
    capture_frame: _AtobInvocationFrame | None = field(repr=False)


@dataclass(frozen=True)
class _ResolvedCallableTarget:
    execution_scope: _Scope | None
    intrinsic_callee: dict[str, Any] | None = field(repr=False)
    bound_arguments: tuple[_ArgumentProjection, ...] = field(default=(), repr=False)
    lexical_capture_frame: _AtobInvocationFrame | None = field(default=None, repr=False)
    constructable: bool = False


@dataclass(frozen=True)
class _AtobGlobalPropertyState:
    value: _AtobValueState
    present: bool | None = True
    writable: bool | None = True
    configurable: bool | None = True


@dataclass(frozen=True)
class _StaticAtobArrayIdentity:
    allocation: dict[str, Any] = field(repr=False)
    scope: _Scope = field(repr=False)
    frame: _AtobInvocationFrame | None = field(repr=False)
    integrity: Literal["mutable", "nonextensible", "sealed", "frozen"] = "mutable"


@dataclass(frozen=True)
class _StaticAtobArrayState:
    element: _AtobGlobalPropertyState
    capture: tuple[_Scope, _EffectPosition, _AtobInvocationFrame | None] | None = field(
        default=None,
        repr=False,
    )
    extensible: bool | None = True
    length_writable: bool | None = True
    bound_receivers: _AtobBoundReceiverAlternatives = _ATOB_UNBOUND_RECEIVER


@dataclass(frozen=True)
class _StaticArgumentVectorCell:
    projection: _ArgumentProjection | None = field(default=None, repr=False)
    present: bool | None = True
    writable: bool | None = True
    configurable: bool | None = True


@dataclass(frozen=True)
class _StaticArgumentVectorMethod:
    method: _ArrayVectorMethod
    own_state: _ArrayVectorMethodState = "absent"
    own_projection: _ArgumentProjection | None = field(default=None, repr=False)
    prototype_state: _ArrayVectorMethodState = "native"
    prototype_projection: _ArgumentProjection | None = field(default=None, repr=False)


@dataclass(frozen=True)
class _StaticArgumentVectorState:
    cells: tuple[_StaticArgumentVectorCell, ...] | None
    methods: tuple[_StaticArgumentVectorMethod, ...]
    extensible: bool | None = True
    length_writable: bool | None = True
    ambiguous: bool = False


@dataclass(frozen=True)
class _StaticAtobObjectIdentity:
    allocation: dict[str, Any] = field(repr=False)
    scope: _Scope = field(repr=False)
    frame: _AtobInvocationFrame | None = field(repr=False)


@dataclass(frozen=True)
class _StaticAtobObjectState:
    property: _AtobGlobalPropertyState
    capture: tuple[_Scope, _EffectPosition, _AtobInvocationFrame | None] | None = field(
        default=None,
        repr=False,
    )
    bound_receivers: _AtobBoundReceiverAlternatives = _ATOB_UNBOUND_RECEIVER


@dataclass(frozen=True)
class _StaticAtobBindingState:
    value: _AtobValueState
    capture: tuple[_Scope, _EffectPosition, _AtobInvocationFrame | None] | None = field(
        default=None,
        repr=False,
    )
    bound_receivers: _AtobBoundReceiverAlternatives = _ATOB_UNBOUND_RECEIVER
    may_be_native: bool = False
    reachable: bool = True
    truthiness: bool | None = None
    nullishness: bool | None = None
    primitive: _StaticAtobPrimitive | None = None


@dataclass(frozen=True)
class _StaticAtobCfgSemantic:
    completion: _StaticAtobCfgCompletion = "normal"
    kind: _StaticAtobCfgValueKind = "unknown"
    binding_state: _StaticAtobBindingState | None = None
    elements: tuple[_StaticAtobCfgSemantic, ...] = ()
    properties: tuple[tuple[str, _StaticAtobCfgSemantic, bool], ...] = ()
    complete: bool = False
    completion_target: _StaticAtobCfgCompletionTarget | None = None


@dataclass(frozen=True)
class _StaticAtobCfgPath:
    state: _StaticAtobBindingState
    conditions: frozenset[tuple[tuple[str, int], bool]] = frozenset()
    semantic: _StaticAtobCfgSemantic = _StaticAtobCfgSemantic()

    @property
    def completion(self) -> _StaticAtobCfgCompletion:
        return self.semantic.completion

    @property
    def completion_target(self) -> _StaticAtobCfgCompletionTarget | None:
        return self.semantic.completion_target


@dataclass(frozen=True)
class _StaticAtobOccurrence:
    binding: _Binding = field(repr=False)
    declaration_node: dict[str, Any] = field(repr=False)
    use_node: dict[str, Any] = field(repr=False)
    execution_scope: _Scope = field(repr=False)
    declaration_path: tuple[tuple[int, str, int | None], ...] = ()
    use_path: tuple[tuple[int, str, int | None], ...] = ()


@dataclass(frozen=True)
class _StaticAtobCfgFrontier:
    statements: tuple[dict[str, Any], ...] = field(repr=False)
    declaration_statement: dict[str, Any] = field(repr=False)
    use_statement: dict[str, Any] = field(repr=False)
    declaration_declarator: dict[str, Any] = field(repr=False)
    declaration_index: int
    use_index: int
    use_ancestor_ids: frozenset[int] = frozenset()


class _StaticStringAnalyzer:
    """Scope-aware, non-executing resolver for a deliberately small string subset."""

    def __init__(
        self,
        root: dict[str, Any],
        context: AnalysisContext | None,
        file_hash: str,
        *,
        atob_trace_work_limit: int | None = None,
        enable_degraded_replay: bool = True,
    ) -> None:
        self.root = root
        self.context = context
        self.file_hash = file_hash
        self.atob_trace_work_limit = (
            _MAX_STATIC_ATOB_TRACE_WORK
            if atob_trace_work_limit is None
            else max(0, atob_trace_work_limit)
        )
        self.enable_degraded_replay = enable_degraded_replay
        self.degraded_replay_total_work_limit: int | None = None
        self.degraded_replay_total_work = 0
        self.degraded_replay_total_work_limit_hit = False
        self.degraded_atob_candidates: tuple[StaticAtobCandidate, ...] = ()
        self.source_content = context.source_content if context is not None else ""
        self.source_identity_matches = bool(
            context is not None and context.file_hash == file_hash and self.source_content
        )
        self.source_has_supplementary = any(ord(char) > 0xFFFF for char in self.source_content)
        root_range = root.get("range")
        root_end = (
            root_range[1]
            if isinstance(root_range, list)
            and len(root_range) == 2
            and isinstance(root_range[1], int)
            else None
        )
        utf16_length = (
            len(self.source_content.encode("utf-16-le")) // 2
            if self.source_has_supplementary
            else len(self.source_content)
        )
        # Acorn reports ESTree ranges/columns in UTF-16 code units. The Python Esprima and
        # tree-sitter backends report Python code-point offsets. The root range distinguishes
        # those contracts without coupling the detector to a particular parser implementation.
        parser_coordinate_space = authoritative_ast_source_coordinate_space(root)
        if parser_coordinate_space is not None:
            self.source_offsets_are_utf16 = parser_coordinate_space == "utf16_code_unit"
        else:
            self.source_offsets_are_utf16 = (
                self.source_has_supplementary
                and root_end == utf16_length
                and root_end != len(self.source_content)
            )
        self.source_line_starts = [0]
        if self.source_offsets_are_utf16:
            self.source_line_starts.extend(
                match.end()
                for match in re.finditer(r"\r\n|[\n\r\u2028\u2029]", self.source_content)
            )
        self.source_offset_cache: dict[tuple[int, int], int] = {}
        self.root_scope = _Scope(parent=None, kind="program")
        self.node_scopes: dict[int, _Scope] = {}
        self.parents: dict[int, dict[str, Any] | None] = {}
        self.static_atob_declarator_parents: dict[int, dict[str, Any]] = {}
        self.nodes: list[dict[str, Any]] = []
        self.node_count = 0
        self.ast_node_cap_hit = False
        self.ast_depth_cap_hit = False
        self.resolve_node_cap_hit = False
        self.concat_provenance_cap_hit = False
        self.resolve_depth_cap_hit = False
        self.resolve_output_cap_hit = False
        self.candidate_cap_hit = False
        self.atob_candidate_cap_hit = False
        self.atob_attempt_work_limit_hit = False
        self.atob_attempt_work = 0
        self.atob_callable_attempt_work_limit_hit = False
        self.atob_callable_attempt_work = 0
        self.atob_decode_limit_hit = False
        self.atob_trace_work_limit_hit = False
        self.atob_call_graph_work_limit_hit = False
        self.atob_call_graph_depth_cap_hit = False
        self.atob_continuation_work_limit_hit = False
        self.atob_continuation_origin_ambiguous = False
        self.atob_continuation_work = 0
        self.atob_continuation_charged_keys: set[tuple[Any, ...]] = set()
        self.atob_provisional_async_resolving: set[tuple[Any, ...]] = set()
        self.atob_binding_state_work = 0
        self.static_atob_origin_ambiguous = False
        self.static_atob_projection_ambiguous = False
        self.static_atob_projection_ambiguous_expression_ranges: set[tuple[int, int]] = set()
        self.blocked_atob_expression_ranges: set[tuple[int, int]] = set()
        self.no_normal_completion_expression_ranges: set[tuple[int, int]] = set()
        self.no_normal_completion_barriers: set[_NoNormalCompletionBarrier] = set()
        self.execution_graph_depth_cap_hit = False
        self.effect_reachable_node_ids: set[int] = set()
        self.node_effect_prefixes: dict[int, tuple[int, int, int]] = {}
        self.dormant_instance_initializer_ids: set[int] = set()
        self.class_constructor_scopes: dict[int, _Scope] = {}
        self.class_instance_method_scopes: dict[int, dict[str, _Scope]] = {}
        self.class_static_method_scopes: dict[int, dict[str, _Scope]] = {}
        self.strict_execution_scope_ids: set[int] = set()
        self.statement_abrupt_cache: dict[int, bool] = {}
        self.runtime_receiver_throw_cache: dict[tuple[int, int], bool] = {}
        self.invalid_atob_receiver_call_keys: set[tuple[int, tuple[Any, ...]]] = set()
        self.receiver_state_cache: dict[
            tuple[int, int, tuple[Any, ...]],
            _AtobReceiverState,
        ] = {}
        self.static_atob_object_state_cache: dict[
            tuple[int, str, int, tuple[Any, ...]],
            _StaticAtobObjectState,
        ] = {}
        self.static_atob_binding_state_cache: dict[
            tuple[Any, ...],
            _StaticAtobBindingState,
        ] = {}
        self.static_atob_cfg_iteration_states: dict[int, _StaticAtobBindingState] = {}
        self.execution_scope_anchors: dict[int, _EffectPosition] = {}
        self.atob_mutations: list[tuple[_Scope, _EffectPosition]] = []
        self.atob_mutation_positions: dict[int, tuple[_EffectPosition, ...]] = {}
        self.atob_mutation_nodes_by_scope: dict[int, tuple[dict[str, Any], ...]] = {}
        self.direct_eval_barrier_positions: dict[int, tuple[_EffectPosition, ...]] = {}
        self.direct_eval_barrier_nodes_by_scope: dict[int, tuple[dict[str, Any], ...]] = {}
        self.function_node_scopes: dict[int, _Scope] = {}
        self.function_scope_nodes: dict[int, dict[str, Any]] = {}
        self.object_owner_identifier_uses: dict[int, tuple[dict[str, Any], ...]] | None = None
        self.object_owner_alias_edges: (
            dict[
                int,
                tuple[tuple[int, _Binding], ...],
            ]
            | None
        ) = None
        self.object_owner_unsafe_nodes: dict[
            tuple[int, str],
            tuple[dict[str, Any], ...],
        ] = {}
        self.object_owner_identity_end_positions: dict[int, tuple[int, ...]] = {}
        self.direct_member_write_index: dict[tuple[int, str], tuple[dict[str, Any], ...]] | None = (
            None
        )
        self.collecting_potential_invocations = False
        self.callable_method_state_cache: dict[
            tuple[str, int, int, int],
            _CallableMethodState,
        ] = {}
        self.rooted_atob_frames: list[_AtobInvocationFrame] = []
        self.rooted_atob_frames_by_call: dict[int, list[_AtobInvocationFrame]] = {}
        self.atob_frame_semantic_keys: dict[int, tuple[Any, ...]] = {}
        self.atob_invocations: list[tuple[_Scope, _EffectPosition, _Scope]] = []
        self.atob_invocation_targets_by_call: dict[
            int,
            tuple[dict[str, Any], _Scope],
        ] = {}
        self.atob_incoming_invocations: dict[int, tuple[tuple[_Scope, _EffectPosition], ...]] = {}
        self.atob_mutating_scope_ids: set[int] = set()
        self.atob_invoked_mutation_positions: dict[int, tuple[_EffectPosition, ...]] = {}
        self.atob_mutation_query_cache: dict[tuple[int, _EffectPosition], bool] = {}
        self.atob_state_event_nodes_by_scope: dict[int, tuple[dict[str, Any], ...]] = {}
        self.atob_state_epoch = 0
        self.atob_state_query_cache: dict[
            tuple[int, _EffectPosition, int],
            _AtobGlobalPropertyState,
        ] = {}
        self.eval_poison_query_cache: dict[tuple[int, _EffectPosition], bool] = {}
        self.eval_call_analysis_cache: dict[
            int,
            tuple[_ResolvedEvalCall, DirectEvalVarBindingAnalysis],
        ] = {}
        self.eval_source_literal_keys: set[_LiteralKey] = set()
        self.direct_eval_incomplete_reasons: set[str] = set()
        self.dynamic_with_scope_unresolved = False
        self.parameter_default_tdz_owner_ids: frozenset[int] | None = None

    def analyze(
        self,
    ) -> tuple[tuple[StaticStringCandidate, ...], tuple[StaticAtobCandidate, ...]]:
        self._visit(self.root, self.root_scope, None, depth=0)
        self._mark_writes()
        self._collect_named_class_phase_tdz_ranges()
        self._collect_call_no_normal_completion_barriers()
        has_atob_authority_witness = self._has_static_atob_authority_witness()
        if has_atob_authority_witness:
            self._collect_atob_mutations()
        self._collect_direct_eval_barriers()
        if has_atob_authority_witness:
            self._collect_atob_invocations()
            self._stabilize_atob_state_ledger()
            if self.atob_continuation_origin_ambiguous:
                self.static_atob_origin_ambiguous = True
            self._collect_active_parameter_default_tdz_ranges()
        candidates = self._collect_candidates()
        atob_candidates = self._collect_atob_candidates() if has_atob_authority_witness else []
        self.degraded_atob_candidates = self._collect_degraded_atob_candidates()
        if self.ast_node_cap_hit:
            _record_public_incomplete(
                self.context,
                phase="static_string_resolution",
                reason="ast_node_cap",
                limit=_MAX_STATIC_AST_NODES,
            )
        if self.ast_depth_cap_hit:
            _record_public_incomplete(
                self.context,
                phase="static_string_resolution",
                reason="ast_depth_cap",
                limit=_MAX_STATIC_AST_DEPTH,
            )
        if self.resolve_node_cap_hit:
            _record_public_incomplete(
                self.context,
                phase="static_string_resolution",
                reason="resolver_node_cap",
                limit=_MAX_STATIC_RESOLVE_NODES,
            )
        if self.concat_provenance_cap_hit:
            _record_public_incomplete(
                self.context,
                phase="static_string_provenance",
                reason="concat_provenance_node_cap",
                limit=_MAX_STATIC_CONCAT_PROVENANCE_NODES,
            )
        if self.resolve_depth_cap_hit:
            _record_public_incomplete(
                self.context,
                phase="static_string_resolution",
                reason="resolver_depth_cap",
                limit=_MAX_STATIC_RESOLVE_DEPTH,
            )
        if self.resolve_output_cap_hit and not self.atob_decode_limit_hit:
            _record_public_incomplete(
                self.context,
                phase="static_string_resolution",
                reason="resolver_output_cap",
                limit=_MAX_STATIC_VALUE_LENGTH,
            )
        if self.candidate_cap_hit and not self.atob_candidate_cap_hit:
            _record_public_incomplete(
                self.context,
                phase="static_string_resolution",
                reason="candidate_cap",
                limit=_MAX_STATIC_CANDIDATES,
            )
        if self.atob_candidate_cap_hit:
            _record_public_incomplete(
                self.context,
                phase="static_atob_resolution",
                reason="candidate_cap",
                limit=_MAX_STATIC_ATOB_CANDIDATES,
            )
        if self.atob_attempt_work_limit_hit:
            _record_public_incomplete(
                self.context,
                phase="static_atob_resolution",
                reason="static_atob_attempt_work_cap",
                limit=_MAX_STATIC_ATOB_ATTEMPT_WORK,
                work=self.atob_attempt_work,
            )
        if self.atob_callable_attempt_work_limit_hit:
            _record_public_incomplete(
                self.context,
                phase="static_atob_execution",
                reason="static_atob_callable_attempt_work_cap",
                limit=_MAX_STATIC_ATOB_CALLABLE_ATTEMPT_WORK,
                work=self.atob_callable_attempt_work,
            )
        if self.atob_decode_limit_hit:
            _record_public_incomplete(
                self.context,
                phase="static_atob_resolution",
                reason="decode_limit",
                limit=_MAX_STATIC_VALUE_LENGTH,
            )
        if self.atob_trace_work_limit_hit:
            _record_public_incomplete(
                self.context,
                phase="static_atob_execution",
                reason="static_atob_origin_work_limit",
                limit=self.atob_trace_work_limit,
            )
        if (
            self.static_atob_origin_ambiguous
            or self.static_atob_projection_ambiguous
            or self.atob_continuation_origin_ambiguous
        ):
            _record_public_incomplete(
                self.context,
                phase="static_atob_execution",
                reason="static_atob_origin_ambiguous",
                limit=_MAX_STATIC_RESOLVE_NODES,
            )
        if self.execution_graph_depth_cap_hit:
            _record_public_incomplete(
                self.context,
                phase="static_atob_execution",
                reason="call_graph_depth_cap",
                limit=_MAX_STATIC_RESOLVE_DEPTH,
            )
        for reason in sorted(self.direct_eval_incomplete_reasons):
            _record_public_incomplete(
                self.context,
                phase="static_eval_scope",
                reason=reason,
                limit=(
                    _MAX_STATIC_RESOLVE_NODES
                    if reason
                    in {
                        "eval_scope_limit_exhausted",
                        "static_atob_origin_ambiguous",
                    }
                    else _MAX_STATIC_VALUE_LENGTH
                ),
            )
        if self.dynamic_with_scope_unresolved:
            _record_public_incomplete(
                self.context,
                phase="static_eval_scope",
                reason="dynamic_with_scope_unresolved",
                limit=_MAX_STATIC_RESOLVE_NODES,
            )
        return tuple(candidates), tuple(atob_candidates)

    def _collect_degraded_atob_candidates(self) -> tuple[StaticAtobCandidate, ...]:
        """Recover exact decoded result evidence without mutating the primary analyzer."""
        if (
            not self.enable_degraded_replay
            or not self.atob_trace_work_limit_hit
            or self.atob_continuation_work_limit_hit
            or self.atob_call_graph_depth_cap_hit
            or self.static_atob_origin_ambiguous
            or self.direct_eval_incomplete_reasons
            or _static_analyzer_hard_incomplete(self)
        ):
            return ()

        replay = self._degraded_replay_fork()
        replay._stabilize_atob_state_ledger()
        if replay._atob_state_epoch_hard_limit_hit():
            return ()
        replay._collect_active_parameter_default_tdz_ranges()
        atob_candidates = replay._collect_atob_candidates()
        if _static_analyzer_incomplete(replay) or replay.atob_call_graph_work_limit_hit:
            return ()
        value_result_ranges = replay._degraded_value_result_expression_ranges()
        degraded: list[StaticAtobCandidate] = []
        for candidate in atob_candidates:
            if not replay._consume_degraded_replay_total_work():
                return ()
            if (
                candidate.expression_range
                not in replay.static_atob_projection_ambiguous_expression_ranges
                and candidate.expression_range in value_result_ranges
            ):
                degraded.append(candidate)
        return tuple(degraded)

    def _degraded_replay_fork(self) -> _StaticStringAnalyzer:
        replay = copy(self)
        for name, value in self.__dict__.items():
            if name == "root":
                continue
            if isinstance(value, dict):
                setattr(replay, name, value.copy())
            elif isinstance(value, list):
                setattr(replay, name, value.copy())
            elif isinstance(value, set):
                setattr(replay, name, value.copy())

        replay.context = None
        replay.atob_trace_work_limit = _MAX_STATIC_ATOB_DEGRADED_REPLAY_WORK
        replay.degraded_replay_total_work_limit = _MAX_STATIC_ATOB_DEGRADED_REPLAY_TOTAL_WORK
        replay.degraded_replay_total_work = 0
        replay.degraded_replay_total_work_limit_hit = False
        replay.enable_degraded_replay = False
        replay.degraded_atob_candidates = ()

        for flag_name in (
            "ast_node_cap_hit",
            "ast_depth_cap_hit",
            "resolve_node_cap_hit",
            "concat_provenance_cap_hit",
            "resolve_depth_cap_hit",
            "resolve_output_cap_hit",
            "candidate_cap_hit",
            "atob_candidate_cap_hit",
            "atob_attempt_work_limit_hit",
            "atob_callable_attempt_work_limit_hit",
            "atob_decode_limit_hit",
            "atob_trace_work_limit_hit",
            "atob_call_graph_work_limit_hit",
            "atob_call_graph_depth_cap_hit",
            "atob_continuation_work_limit_hit",
            "static_atob_origin_ambiguous",
            "static_atob_projection_ambiguous",
            "execution_graph_depth_cap_hit",
            "dynamic_with_scope_unresolved",
            "degraded_replay_total_work_limit_hit",
        ):
            setattr(replay, flag_name, False)
        replay.atob_attempt_work = 0
        replay.atob_callable_attempt_work = 0
        replay.atob_binding_state_work = 0
        replay.atob_continuation_work = 0
        replay.atob_continuation_charged_keys = set()
        replay.atob_state_epoch = 0
        replay.collecting_potential_invocations = False

        replay.runtime_receiver_throw_cache = {}
        replay.invalid_atob_receiver_call_keys = set()
        replay.receiver_state_cache = {}
        replay.static_atob_object_state_cache = {}
        replay.static_atob_binding_state_cache = {}
        replay.static_atob_cfg_iteration_states = {}
        replay.callable_method_state_cache = {}
        replay.rooted_atob_frames = []
        replay.rooted_atob_frames_by_call = {}
        replay.atob_frame_semantic_keys = {}
        replay.atob_mutation_query_cache = {}
        replay.atob_state_event_nodes_by_scope = {}
        replay.atob_state_query_cache = {}
        replay.eval_poison_query_cache = {}
        replay.blocked_atob_expression_ranges = set()
        replay.direct_eval_incomplete_reasons = set()
        return replay

    def _degraded_value_result_expression_ranges(self) -> frozenset[tuple[int, int]]:
        publishing_frames_by_scope: dict[int, list[_AtobInvocationFrame]] = {}
        for frame in self.rooted_atob_frames:
            if frame.publishes_return_value:
                publishing_frames_by_scope.setdefault(id(frame.execution_scope), []).append(frame)
        result: set[tuple[int, int]] = set()
        for node in self.nodes:
            if node.get("type") != "CallExpression":
                continue
            scope = self.node_scopes.get(id(node), self.root_scope)
            execution_scope = self._nearest_function_scope(scope)
            if execution_scope is self.root_scope:
                result.add(self._node_range(node))
                continue
            if any(
                self._frame_executes_node(frame, node)
                for frame in publishing_frames_by_scope.get(id(execution_scope), ())
            ):
                result.add(self._node_range(node))
        return frozenset(result)

    def _has_static_atob_authority_witness(self) -> bool:
        if self._parameter_default_tdz_owners():
            return True
        for node in self.nodes:
            node_type = node.get("type")
            if node_type == "Identifier" and node.get("name") in {
                "Function",
                "atob",
                "eval",
                "setInterval",
                "setTimeout",
            }:
                return True
            if node_type == "Literal":
                value = node.get("value")
                if isinstance(value, str) and "atob" in value:
                    return True
            if node_type == "TemplateElement":
                value = node.get("value")
                if isinstance(value, dict) and any(
                    isinstance(part, str) and "atob" in part
                    for part in (value.get("cooked"), value.get("raw"))
                ):
                    return True
            if node_type == "MemberExpression":
                if node.get("computed"):
                    return True
                member_name = self._member_name(node)
                if member_name in {"Function", "atob", "constructor", "eval"}:
                    return True
            if node_type in {"CallExpression", "NewExpression"}:
                scope = self.node_scopes.get(id(node), self.root_scope)
                if self._call_requires_parameter_execution_analysis(
                    node, scope
                ) or self._call_target_requires_full_authority_analysis(node, scope):
                    return True
        return False

    def _consume_degraded_replay_total_work(self) -> bool:
        limit = self.degraded_replay_total_work_limit
        if limit is None:
            return True
        if self.degraded_replay_total_work >= limit:
            self.degraded_replay_total_work_limit_hit = True
            return False
        self.degraded_replay_total_work += 1
        return True

    def _call_requires_parameter_execution_analysis(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> bool:
        if id(node) not in self.effect_reachable_node_ids:
            return False
        target_scope = self._resolve_invoked_function(
            node.get("callee"),
            scope,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if target_scope is None or (
            node.get("type") == "NewExpression"
            and not self._function_scope_is_constructable(target_scope)
        ):
            return False
        function_node = self.function_scope_nodes.get(id(target_scope))
        parameters = function_node.get("params") if isinstance(function_node, dict) else None
        if not isinstance(parameters, list):
            return False
        return any(
            isinstance(parameter, dict)
            and (
                parameter.get("type") in {"ArrayPattern", "AssignmentPattern", "ObjectPattern"}
                or parameter.get("type") == "RestElement"
                and isinstance(parameter.get("argument"), dict)
                and parameter["argument"].get("type") != "Identifier"
            )
            for parameter in parameters
        )

    def _call_target_binding(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> tuple[_Binding, dict[str, Any]] | None:
        target = self._unwrap_parenthesized(node.get("callee"))
        while isinstance(target, dict) and target.get("type") == "MemberExpression":
            target = self._unwrap_parenthesized(target.get("object"))
        if not isinstance(target, dict) or target.get("type") != "Identifier":
            return None
        name = target.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        return (binding, target) if binding is not None else None

    def _identifier_is_runtime_reference(self, node: dict[str, Any]) -> bool:
        parent = self.parents.get(id(node))
        if not isinstance(parent, dict):
            return False
        parent_type = parent.get("type")
        if parent_type == "MemberExpression":
            return parent.get("object") is node or bool(parent.get("computed"))
        if parent_type in {"MethodDefinition", "PropertyDefinition", "Property"}:
            if parent.get("key") is not node:
                return True
            return bool(
                parent.get("computed")
                or parent_type == "Property"
                and parent.get("shorthand")
                and parent.get("value") is node
            )
        if parent_type in {
            "BreakStatement",
            "ClassDeclaration",
            "ClassExpression",
            "ContinueStatement",
            "FunctionDeclaration",
            "FunctionExpression",
            "ImportDefaultSpecifier",
            "ImportNamespaceSpecifier",
            "ImportSpecifier",
            "LabeledStatement",
            "MetaProperty",
            "VariableDeclarator",
        }:
            return False
        return True

    def _parameter_index_containing(
        self,
        node: dict[str, Any],
        parameters: list[Any],
    ) -> int | None:
        for index, parameter in enumerate(parameters):
            if not isinstance(parameter, dict):
                continue
            if node is parameter or self._ast_identity_path(node, parameter) is not None:
                return index
        return None

    def _parameter_default_tdz_owners(self) -> frozenset[int]:
        cached = self.parameter_default_tdz_owner_ids
        if cached is not None:
            return cached
        owners: set[int] = set()
        for node in self.nodes:
            if node.get("type") != "Identifier" or not self._identifier_is_runtime_reference(node):
                continue
            scope = self.node_scopes.get(id(node), self.root_scope)
            execution_scope = self._nearest_function_scope(scope)
            binding_name = node.get("name")
            binding = (
                self._lookup_binding(binding_name, scope) if isinstance(binding_name, str) else None
            )
            if binding is None or binding.kind != "parameter":
                continue
            owner = self._default_parameter_owner(node, execution_scope)
            function_node = self.function_scope_nodes.get(id(execution_scope))
            parameters = function_node.get("params") if isinstance(function_node, dict) else None
            declaration_node = binding.declaration_node
            if (
                owner is None
                or not isinstance(parameters, list)
                or not isinstance(declaration_node, dict)
            ):
                continue
            owner_index = self._parameter_index_containing(owner, parameters)
            binding_index = self._parameter_index_containing(declaration_node, parameters)
            if owner_index is None or binding_index is None:
                continue
            if binding_index > owner_index:
                owners.add(id(owner))
                continue
            owner_left = owner.get("left")
            if (
                binding_index == owner_index
                and isinstance(owner_left, dict)
                and (
                    declaration_node is owner_left
                    or self._ast_identity_path(declaration_node, owner_left) is not None
                )
            ):
                owners.add(id(owner))
        self.parameter_default_tdz_owner_ids = frozenset(owners)
        return self.parameter_default_tdz_owner_ids

    def _collect_active_parameter_default_tdz_ranges(self) -> None:
        for frame in self.rooted_atob_frames:
            if (
                frame.parameter_definitely_abrupt
                and self._function_scope_call_mode(frame.execution_scope) != "async"
            ):
                self._record_no_normal_completion_expression(
                    frame.call_node,
                    phase="post_arguments",
                    barrier_range=frame.parameter_abrupt_range,
                )

    def _call_target_is_named_class_phase_tdz(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> bool:
        resolved = self._call_target_binding(node, scope)
        if resolved is None:
            return False
        binding, _target = resolved
        class_node = binding.class_node
        if binding.kind not in {"ClassDeclaration", "ClassExpression"} or not isinstance(
            class_node, dict
        ):
            return False
        effect_prefix = self.node_effect_prefixes.get(id(node))
        return bool(
            effect_prefix is not None
            and effect_prefix[0] == self._range_start(class_node)
            and effect_prefix[1] in {1, 2}
        )

    def _collect_named_class_phase_tdz_ranges(self) -> None:
        for node in self.nodes:
            if id(node) not in self.effect_reachable_node_ids or node.get("type") not in {
                "CallExpression",
                "NewExpression",
                "ForOfStatement",
                "SpreadElement",
            }:
                continue
            scope = self.node_scopes.get(id(node), self.root_scope)
            if self._call_target_is_named_class_phase_tdz(node, scope):
                self._record_no_normal_completion_expression(
                    node,
                    phase="callee",
                    barrier_node=node.get("callee"),
                )

    def _call_target_requires_full_authority_analysis(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> bool:
        resolved = self._call_target_binding(node, scope)
        if resolved is None:
            return False
        binding, _target = resolved
        if binding.kind in {"ClassDeclaration", "ClassExpression", "dynamic", "with_property"}:
            return True
        return bool(
            binding.kind not in {"function", "import", "parameter"}
            and self._nearest_function_scope(scope)
            is not self._nearest_function_scope(binding.scope)
        )

    def _call_target_is_definitely_uninitialized(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> bool:
        resolved = self._call_target_binding(node, scope)
        if resolved is None:
            return False
        binding, target = resolved
        execution_scope = self._nearest_function_scope(scope)
        if execution_scope is not self._nearest_function_scope(binding.scope):
            return False
        if binding.kind in {"const", "let"} and self._binding_is_lexically_uninitialized_at(
            binding,
            target,
            scope,
        ):
            return True
        if binding.kind not in {"let", "var"}:
            return False
        if binding.init is not None and binding.declaration_start < self._range_start(target):
            return False
        if any(write_scope is not execution_scope for write_scope, _position in binding.writes):
            return False
        cutoff = self._effect_position(target, at_end=False)
        prior_writes = binding.write_positions_by_scope.get(id(execution_scope), ())
        return bisect_left(prior_writes, cutoff) == 0

    def _identifier_runtime_initialization_state(
        self,
        node: Any,
        scope: _Scope,
    ) -> Literal["lexical_tdz", "undefined", "initialized", "unknown"]:
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return "unknown"
        name = node.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if binding is None:
            return "unknown"
        if binding.kind in {"const", "let"} and self._binding_is_lexically_uninitialized_at(
            binding,
            node,
            scope,
        ):
            return "lexical_tdz"
        if binding.kind not in {"let", "var"}:
            return "initialized"
        if binding.init is not None and binding.declaration_start < self._range_start(node):
            return "initialized"
        execution_scope = self._nearest_function_scope(scope)
        if any(write_scope is not execution_scope for write_scope, _position in binding.writes):
            return "unknown"
        cutoff = self._effect_position(node, at_end=False)
        prior_writes = binding.write_positions_by_scope.get(id(execution_scope), ())
        return "unknown" if bisect_left(prior_writes, cutoff) else "undefined"

    def _callee_reference_barrier(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int = 0,
    ) -> dict[str, Any] | None:
        if not isinstance(node, dict):
            return None
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return None
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._callee_reference_barrier(
                node.get("expression"),
                scope,
                depth=depth + 1,
            )
        if node_type == "Identifier":
            return (
                node
                if self._identifier_runtime_initialization_state(node, scope) == "lexical_tdz"
                else None
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            if not isinstance(expressions, list):
                return None
            for expression in expressions:
                barrier = self._callee_reference_barrier(
                    expression,
                    scope,
                    depth=depth + 1,
                )
                if barrier is not None:
                    return barrier
            return None
        if node_type != "MemberExpression":
            return None
        owner = self._unwrap_parenthesized(node.get("object"))
        owner_barrier = self._callee_reference_barrier(
            owner,
            scope,
            depth=depth + 1,
        )
        if owner_barrier is not None:
            return owner_barrier
        if (
            isinstance(owner, dict)
            and owner.get("type") == "Identifier"
            and self._identifier_runtime_initialization_state(owner, scope) == "undefined"
        ):
            return None if node.get("optional") else owner
        if node.get("computed"):
            return self._callee_reference_barrier(
                node.get("property"),
                scope,
                depth=depth + 1,
            )
        return None

    def _callee_is_definitely_noncallable(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int = 0,
    ) -> bool:
        if not isinstance(node, dict) or depth > _MAX_STATIC_RESOLVE_DEPTH:
            return False
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._callee_is_definitely_noncallable(
                node.get("expression"),
                scope,
                depth=depth + 1,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return bool(
                isinstance(expressions, list)
                and expressions
                and self._callee_is_definitely_noncallable(
                    expressions[-1],
                    scope,
                    depth=depth + 1,
                )
            )
        if node_type == "Identifier":
            name = node.get("name")
            binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
            if binding is not None and binding.class_node is not None:
                return True
            return self._identifier_runtime_initialization_state(node, scope) == "undefined"
        primitive = self._static_atob_exact_primitive(node, scope)
        return primitive is not None

    def _optional_callee_is_definitely_nullish(
        self,
        node: Any,
        scope: _Scope,
    ) -> bool:
        target = self._unwrap_parenthesized(node)
        if not isinstance(target, dict):
            return False
        if target.get("type") == "MemberExpression" and target.get("optional"):
            owner = self._unwrap_parenthesized(target.get("object"))
            if (
                isinstance(owner, dict)
                and owner.get("type") == "Identifier"
                and self._identifier_runtime_initialization_state(owner, scope) == "undefined"
            ):
                return True
            return self._static_nullishness(owner, scope) is True
        if target.get("type") == "Identifier":
            return bool(
                target.get("optional")
                and self._identifier_runtime_initialization_state(target, scope) == "undefined"
            )
        return False

    def _callee_is_definitely_nonconstructable(
        self,
        node: Any,
        scope: _Scope,
    ) -> bool:
        if (
            self._resolve_class_node(
                node,
                scope,
                depth=0,
                budget=[0],
                resolving=set(),
            )
            is not None
        ):
            return False
        target = self._resolve_callable_target(
            node,
            scope,
            None,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if target is not None:
            return not target.constructable
        return self._callee_is_definitely_noncallable(node, scope)

    def _collect_call_no_normal_completion_barriers(self) -> None:
        for node in self.nodes:
            if id(node) not in self.effect_reachable_node_ids or node.get("type") not in {
                "CallExpression",
                "NewExpression",
            }:
                continue
            scope = self.node_scopes.get(id(node), self.root_scope)
            callee = node.get("callee")
            callee_barrier = self._callee_reference_barrier(callee, scope)
            if callee_barrier is not None:
                self._record_no_normal_completion_expression(
                    node,
                    phase="callee",
                    barrier_node=callee_barrier,
                )
                continue
            if self._optional_callee_is_definitely_nullish(callee, scope):
                continue
            arguments = node.get("arguments")
            if isinstance(arguments, list):
                for argument_index, argument in enumerate(arguments):
                    argument_barrier = self._callee_reference_barrier(argument, scope)
                    if argument_barrier is None:
                        continue
                    self._record_no_normal_completion_expression(
                        node,
                        phase="argument",
                        barrier_node=argument_barrier,
                        argument_index=argument_index,
                    )
                    break
                else:
                    definitely_invalid = (
                        self._callee_is_definitely_noncallable(callee, scope)
                        if node.get("type") == "CallExpression"
                        else self._callee_is_definitely_nonconstructable(callee, scope)
                    )
                    if definitely_invalid:
                        self._record_no_normal_completion_expression(
                            node,
                            phase="post_arguments",
                            barrier_node=callee,
                        )

    def _visit(
        self,
        node: Any,
        scope: _Scope,
        parent: dict[str, Any] | None,
        *,
        depth: int,
        reuse_block_scope: bool = False,
        effects_reachable: bool = True,
        effect_prefix: tuple[int, int, int] | None = None,
    ) -> None:
        if not isinstance(node, dict):
            return
        node_type = node.get("type")
        parent_is_concat = bool(
            isinstance(parent, dict)
            and parent.get("type") == "BinaryExpression"
            and parent.get("operator") == "+"
        )
        bounded_concat_depth = (
            node_type == "BinaryExpression" and node.get("operator") == "+"
        ) or parent_is_concat
        if depth > _MAX_STATIC_AST_DEPTH and (
            not bounded_concat_depth or depth > _MAX_STATIC_CONCAT_AST_DEPTH
        ):
            self.ast_depth_cap_hit = True
            return
        if self.node_count >= _MAX_STATIC_AST_NODES:
            self.ast_node_cap_hit = True
            return
        self.node_count += 1
        self.nodes.append(node)
        self.node_scopes[id(node)] = scope
        self.parents[id(node)] = parent
        if id(node) in self.dormant_instance_initializer_ids:
            effects_reachable = False
        if effects_reachable:
            self.effect_reachable_node_ids.add(id(node))
        prepared_prefix = self.node_effect_prefixes.get(id(node))
        if prepared_prefix is not None:
            effect_prefix = prepared_prefix
        elif effect_prefix is not None:
            self.node_effect_prefixes[id(node)] = effect_prefix
        if node_type == "Program":
            self.execution_scope_anchors[id(scope)] = (0, 0, 0, 0)
            if self._body_has_module_syntax(node.get("body")) or self._body_is_strict(
                node.get("body")
            ):
                self.strict_execution_scope_ids.add(id(scope))
            next_statement_reachable = effects_reachable
            for statement in node.get("body", []):
                self._visit(
                    statement,
                    scope,
                    node,
                    depth=depth + 1,
                    effects_reachable=next_statement_reachable,
                    effect_prefix=effect_prefix,
                )
                if next_statement_reachable and self._statement_always_abrupt(statement, scope):
                    next_statement_reachable = False
            return

        if node_type in {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}:
            identifier = node.get("id")
            if node_type == "FunctionDeclaration" and isinstance(identifier, dict):
                self._declare_pattern(identifier, scope, kind="function", init=None)
            function_scope = _Scope(parent=scope, kind="function")
            self.function_node_scopes[id(node)] = function_scope
            self.function_scope_nodes[id(function_scope)] = node
            self.execution_scope_anchors[id(function_scope)] = self._effect_position(
                node,
                at_end=False,
            )
            parent_execution_scope = self._nearest_function_scope(scope)
            body = node.get("body")
            if (
                id(parent_execution_scope) in self.strict_execution_scope_ids
                or self._scope_has_class_strictness(scope)
                or (isinstance(parent, dict) and parent.get("type") == "MethodDefinition")
                or (
                    isinstance(body, dict)
                    and body.get("type") == "BlockStatement"
                    and self._body_is_strict(body.get("body"))
                )
            ):
                self.strict_execution_scope_ids.add(id(function_scope))
            if node_type == "FunctionDeclaration" and isinstance(identifier, dict):
                name = identifier.get("name")
                binding = scope.bindings.get(name) if isinstance(name, str) else None
                if binding is not None and not binding.mutable:
                    binding.function_scope = function_scope
            if (
                node_type == "FunctionExpression"
                and isinstance(identifier, dict)
                and identifier.get("type") == "Identifier"
            ):
                self._declare_pattern(identifier, function_scope, kind="function", init=None)
                name = identifier.get("name")
                binding = function_scope.bindings.get(name) if isinstance(name, str) else None
                if binding is not None and not binding.mutable:
                    binding.function_scope = function_scope
            parameters = node.get("params", [])
            for parameter in parameters:
                self._declare_pattern(parameter, function_scope, kind="parameter", init=None)
                self._visit(
                    parameter,
                    function_scope,
                    node,
                    depth=depth + 1,
                    effects_reachable=True,
                    effect_prefix=None,
                )
            body_scope = (
                _Scope(parent=function_scope, kind="function_body")
                if any(
                    isinstance(parameter, dict) and parameter.get("type") != "Identifier"
                    for parameter in parameters
                )
                else function_scope
            )
            self._visit(
                body,
                body_scope,
                node,
                depth=depth + 1,
                reuse_block_scope=True,
                effects_reachable=True,
                effect_prefix=None,
            )
            return

        if node_type in {"ClassDeclaration", "ClassExpression"}:
            identifier = node.get("id")
            if node_type == "ClassDeclaration" and isinstance(identifier, dict):
                self._declare_pattern(
                    identifier,
                    scope,
                    kind="ClassDeclaration",
                    init=None,
                )
            class_scope = _Scope(parent=scope, kind="class")
            if isinstance(identifier, dict):
                self._declare_pattern(
                    identifier,
                    class_scope,
                    kind=str(node_type),
                    init=None,
                )
                self._visit(
                    identifier,
                    class_scope,
                    node,
                    depth=depth + 1,
                    effects_reachable=effects_reachable,
                    effect_prefix=effect_prefix,
                )
            self._prepare_class_effects(node)
            self._visit(
                node.get("superClass"),
                class_scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            self._visit(
                node.get("body"),
                class_scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            self._bind_class_constructor(identifier, scope, class_scope, node)
            return

        if node_type == "StaticBlock":
            static_block_scope = _Scope(parent=scope, kind="static_block")
            self.node_scopes[id(node)] = static_block_scope
            next_statement_reachable = effects_reachable
            for statement in node.get("body", []):
                self._visit(
                    statement,
                    static_block_scope,
                    node,
                    depth=depth + 1,
                    effects_reachable=next_statement_reachable,
                    effect_prefix=effect_prefix,
                )
                if next_statement_reachable and self._statement_always_abrupt(
                    statement,
                    static_block_scope,
                ):
                    next_statement_reachable = False
            return

        if node_type == "WithStatement":
            with_object = node.get("object")
            with_properties = self._exact_with_properties(with_object)
            self._visit(
                with_object,
                scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            with_scope = _Scope(
                parent=scope,
                kind="with",
                dynamic_object_environment=with_properties is None,
            )
            if with_properties is None:
                self.dynamic_with_scope_unresolved = True
            else:
                declaration_start = (
                    self._range_start(with_object)
                    if isinstance(with_object, dict)
                    else self._range_start(node)
                )
                for name, value in with_properties.items():
                    with_scope.bindings[name] = _Binding(
                        kind="with_property",
                        init=value,
                        scope=with_scope,
                        declaration_start=declaration_start,
                    )
            self._visit(
                node.get("body"),
                with_scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            return

        if node_type == "BlockStatement":
            block_scope = scope if reuse_block_scope else _Scope(parent=scope, kind="block")
            self.node_scopes[id(node)] = block_scope
            next_statement_reachable = effects_reachable
            for statement in node.get("body", []):
                self._visit(
                    statement,
                    block_scope,
                    node,
                    depth=depth + 1,
                    effects_reachable=next_statement_reachable,
                    effect_prefix=effect_prefix,
                )
                if next_statement_reachable and self._statement_always_abrupt(
                    statement, block_scope
                ):
                    next_statement_reachable = False
            return

        if node_type == "CatchClause":
            catch_scope = _Scope(parent=scope, kind="block")
            self.node_scopes[id(node)] = catch_scope
            parameter = node.get("param")
            self._declare_pattern(parameter, catch_scope, kind="parameter", init=None)
            self._visit(
                parameter,
                catch_scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            self._visit(
                node.get("body"),
                catch_scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            return

        if node_type == "IfStatement":
            test = node.get("test")
            self._visit(
                test,
                scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            test_throws = self._expression_always_throws_invalid_eval(
                test,
                scope,
            )
            truthiness = self._static_truthiness(test, scope)
            self._visit(
                node.get("consequent"),
                scope,
                node,
                depth=depth + 1,
                effects_reachable=(
                    effects_reachable and not test_throws and truthiness is not False
                ),
                effect_prefix=effect_prefix,
            )
            self._visit(
                node.get("alternate"),
                scope,
                node,
                depth=depth + 1,
                effects_reachable=(
                    effects_reachable and not test_throws and truthiness is not True
                ),
                effect_prefix=effect_prefix,
            )
            return

        if node_type == "WhileStatement":
            test = node.get("test")
            self._visit(
                test,
                scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            self._visit(
                node.get("body"),
                scope,
                node,
                depth=depth + 1,
                effects_reachable=(
                    effects_reachable and self._static_truthiness(test, scope) is not False
                ),
                effect_prefix=effect_prefix,
            )
            return

        if node_type == "ForStatement":
            loop_scope = _Scope(parent=scope, kind="block")
            self.node_scopes[id(node)] = loop_scope
            init = node.get("init")
            test = node.get("test")
            body_reachable = effects_reachable and self._for_body_may_execute(node, loop_scope)
            self._visit(
                init,
                loop_scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            self._visit(
                test,
                loop_scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            self._visit(
                node.get("body"),
                loop_scope,
                node,
                depth=depth + 1,
                effects_reachable=body_reachable,
                effect_prefix=effect_prefix,
            )
            self._visit(
                node.get("update"),
                loop_scope,
                node,
                depth=depth + 1,
                effects_reachable=body_reachable,
                effect_prefix=effect_prefix,
            )
            return

        if node_type in {"ForInStatement", "ForOfStatement"}:
            loop_scope = _Scope(parent=scope, kind="block")
            self.node_scopes[id(node)] = loop_scope
            right = node.get("right")
            body_reachable = effects_reachable and not self._known_empty_iterable(right)
            self._visit(
                node.get("left"),
                loop_scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            self._visit(
                right,
                loop_scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            self._visit(
                node.get("body"),
                loop_scope,
                node,
                depth=depth + 1,
                effects_reachable=body_reachable,
                effect_prefix=effect_prefix,
            )
            return

        if node_type in {
            "ArrayExpression",
            "BinaryExpression",
            "CallExpression",
            "NewExpression",
            "SequenceExpression",
        }:
            ordered_children: list[Any]
            if node_type == "ArrayExpression":
                ordered_children = list(node.get("elements", []) or [])
            elif node_type == "BinaryExpression":
                ordered_children = [node.get("left"), node.get("right")]
            elif node_type == "SequenceExpression":
                ordered_children = list(node.get("expressions", []) or [])
            else:
                ordered_children = [
                    node.get("callee"),
                    *(node.get("arguments", []) or []),
                ]
            self._visit_ordered_effect_nodes(
                ordered_children,
                scope,
                node,
                depth,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            return

        if node_type == "ObjectExpression":
            self._visit_ordered_effect_nodes(
                list(node.get("properties", []) or []),
                scope,
                node,
                depth,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            return

        if node_type == "Property":
            key = node.get("key")
            value_reachable = effects_reachable
            self._visit(
                key,
                scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            if (
                node.get("computed")
                and effects_reachable
                and self._expression_always_throws_invalid_eval(key, scope)
            ):
                value_reachable = False
            self._visit(
                node.get("value"),
                scope,
                node,
                depth=depth + 1,
                effects_reachable=value_reachable,
                effect_prefix=effect_prefix,
            )
            return

        if node_type == "TemplateLiteral":
            for quasi in node.get("quasis", []) or []:
                self._visit(
                    quasi,
                    scope,
                    node,
                    depth=depth + 1,
                    effects_reachable=effects_reachable,
                    effect_prefix=effect_prefix,
                )
            self._visit_ordered_effect_nodes(
                list(node.get("expressions", []) or []),
                scope,
                node,
                depth,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            return

        if node_type in {"LogicalExpression", "ConditionalExpression"}:
            self._visit_conditional_expression(
                node,
                scope,
                depth,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            return

        if node_type == "SwitchStatement":
            switch_scope = _Scope(parent=scope, kind="block")
            self.node_scopes[id(node)] = switch_scope
            self._visit_children(
                node,
                switch_scope,
                depth,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            return

        if node_type == "VariableDeclaration":
            kind = str(node.get("kind", "var"))
            declaration_scope = self._nearest_var_scope(scope) if kind == "var" else scope
            declarations = node.get("declarations", [])
            for declaration in declarations:
                if not isinstance(declaration, dict):
                    continue
                self.static_atob_declarator_parents[id(declaration)] = node
                identifier = declaration.get("id")
                init = declaration.get("init")
                static_init = init if isinstance(init, dict) else None
                self._declare_pattern(
                    identifier,
                    declaration_scope,
                    kind=kind,
                    init=static_init,
                )
            for declaration in declarations:
                if not isinstance(declaration, dict):
                    continue
                declaration_reachable = effects_reachable
                self._visit(
                    declaration.get("id"),
                    scope,
                    declaration,
                    depth=depth + 1,
                    effects_reachable=declaration_reachable,
                    effect_prefix=effect_prefix,
                )
                init = declaration.get("init")
                self._visit(
                    init,
                    scope,
                    declaration,
                    depth=depth + 1,
                    effects_reachable=declaration_reachable,
                    effect_prefix=effect_prefix,
                )
                if declaration_reachable and self._expression_always_throws_invalid_eval(
                    init,
                    scope,
                ):
                    effects_reachable = False
            return

        if node_type == "ImportDeclaration":
            identifier = node.get("id")
            self._declare_pattern(identifier, scope, kind=str(node_type), init=None)
            for specifier in node.get("specifiers", []):
                if isinstance(specifier, dict):
                    self._declare_pattern(
                        specifier.get("local"),
                        scope,
                        kind="import",
                        init=None,
                    )

        self._visit_children(
            node,
            scope,
            depth,
            effects_reachable=effects_reachable,
            effect_prefix=effect_prefix,
        )

    def _visit_ordered_effect_nodes(
        self,
        children: list[Any],
        scope: _Scope,
        parent: dict[str, Any],
        depth: int,
        *,
        effects_reachable: bool,
        effect_prefix: tuple[int, int, int] | None,
    ) -> None:
        next_child_reachable = effects_reachable
        for child in children:
            self._visit(
                child,
                scope,
                parent,
                depth=depth + 1,
                effects_reachable=next_child_reachable,
                effect_prefix=effect_prefix,
            )
            if next_child_reachable and self._expression_always_throws_invalid_eval(child, scope):
                next_child_reachable = False

    def _visit_children(
        self,
        node: dict[str, Any],
        scope: _Scope,
        depth: int,
        *,
        effects_reachable: bool,
        effect_prefix: tuple[int, int, int] | None,
    ) -> None:
        for key, value in node.items():
            if key in {"loc", "range", "raw"}:
                continue
            if isinstance(value, dict):
                self._visit(
                    value,
                    scope,
                    node,
                    depth=depth + 1,
                    effects_reachable=effects_reachable,
                    effect_prefix=effect_prefix,
                )
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, dict):
                        self._visit(
                            item,
                            scope,
                            node,
                            depth=depth + 1,
                            effects_reachable=effects_reachable,
                            effect_prefix=effect_prefix,
                        )

    @staticmethod
    def _body_is_strict(body: Any) -> bool:
        if not isinstance(body, list):
            return False
        for statement in body:
            if not isinstance(statement, dict):
                return False
            directive = statement.get("directive")
            if isinstance(directive, str):
                if directive == "use strict":
                    return True
                continue
            expression = statement.get("expression")
            if (
                statement.get("type") == "ExpressionStatement"
                and isinstance(expression, dict)
                and expression.get("type") == "Literal"
                and isinstance(expression.get("value"), str)
            ):
                if expression.get("value") == "use strict":
                    return True
                continue
            return False
        return False

    @staticmethod
    def _body_has_module_syntax(body: Any) -> bool:
        if not isinstance(body, list):
            return False
        return any(
            isinstance(statement, dict)
            and statement.get("type")
            in {
                "ExportAllDeclaration",
                "ExportDefaultDeclaration",
                "ExportNamedDeclaration",
                "ImportDeclaration",
            }
            for statement in body
        )

    @staticmethod
    def _scope_has_class_strictness(scope: _Scope) -> bool:
        current: _Scope | None = scope
        while current is not None and current.kind not in {"program", "function"}:
            if current.kind in {"class", "static_block"}:
                return True
            current = current.parent
        return False

    def _assign_effect_prefix(
        self,
        root: Any,
        prefix: tuple[int, int, int],
    ) -> None:
        stack: list[Any] = [root]
        visited = 0
        while stack and visited < _MAX_STATIC_AST_NODES:
            current = stack.pop()
            if not isinstance(current, dict):
                continue
            visited += 1
            self.node_effect_prefixes[id(current)] = prefix
            if current.get("type") in {
                "FunctionDeclaration",
                "FunctionExpression",
                "ArrowFunctionExpression",
            }:
                continue
            for key, value in current.items():
                if key in {"loc", "range", "raw"}:
                    continue
                if isinstance(value, dict):
                    stack.append(value)
                elif isinstance(value, list):
                    stack.extend(item for item in value if isinstance(item, dict))

    def _prepare_class_effects(self, node: dict[str, Any]) -> None:
        class_start = self._range_start(node)
        super_class = node.get("superClass")
        if isinstance(super_class, dict):
            self._assign_effect_prefix(super_class, (class_start, 1, 0))
        body = node.get("body")
        elements = body.get("body", []) if isinstance(body, dict) else []
        computed_ordinal = 0
        for element in elements:
            if not isinstance(element, dict) or not element.get("computed"):
                continue
            key = element.get("key")
            if isinstance(key, dict):
                self._assign_effect_prefix(
                    key,
                    (class_start, 2, computed_ordinal),
                )
                computed_ordinal += 1
        static_ordinal = 0
        for element in elements:
            if not isinstance(element, dict):
                continue
            element_type = element.get("type")
            if element_type == "StaticBlock":
                self._assign_effect_prefix(
                    element,
                    (class_start, 3, static_ordinal),
                )
                static_ordinal += 1
                continue
            if element_type != "PropertyDefinition":
                continue
            value = element.get("value")
            if not isinstance(value, dict):
                continue
            if element.get("static"):
                self._assign_effect_prefix(
                    value,
                    (class_start, 3, static_ordinal),
                )
                static_ordinal += 1
            else:
                self.dormant_instance_initializer_ids.add(id(value))

    def _bind_class_constructor(
        self,
        identifier: Any,
        outer_scope: _Scope,
        class_scope: _Scope,
        class_node: dict[str, Any],
    ) -> None:
        body = class_node.get("body")
        elements = body.get("body", []) if isinstance(body, dict) else []
        constructor_scope: _Scope | None = None
        instance_methods: dict[str, _Scope] = {}
        static_methods: dict[str, _Scope] = {}
        for element in elements:
            if not isinstance(element, dict) or element.get("type") != "MethodDefinition":
                continue
            value = element.get("value")
            method_scope = (
                self.function_node_scopes.get(id(value)) if isinstance(value, dict) else None
            )
            if method_scope is None:
                continue
            if element.get("kind") == "constructor":
                constructor_scope = method_scope
                continue
            method_name = _static_property_name(element)
            if method_name is None:
                continue
            target = static_methods if element.get("static") else instance_methods
            target[method_name] = method_scope
        if constructor_scope is not None:
            self.class_constructor_scopes[id(class_node)] = constructor_scope
        if instance_methods:
            self.class_instance_method_scopes[id(class_node)] = instance_methods
        if static_methods:
            self.class_static_method_scopes[id(class_node)] = static_methods
        if not isinstance(identifier, dict):
            return
        name = identifier.get("name")
        if not isinstance(name, str):
            return
        for binding_scope in (outer_scope, class_scope):
            binding = binding_scope.bindings.get(name)
            if binding is not None and not binding.mutable:
                binding.class_node = class_node

    def _effect_position(
        self,
        node: Any,
        *,
        at_end: bool,
    ) -> _EffectPosition:
        if not isinstance(node, dict):
            return (0, 0, 0, 0)
        start, end = self._node_range(node)
        source_position = end if at_end else start
        prefix = self.node_effect_prefixes.get(id(node))
        if prefix is not None:
            return (*prefix, source_position)
        return (source_position, 0, 0, source_position)

    def _static_truthiness(self, node: Any, scope: _Scope) -> bool | None:
        if not isinstance(node, dict):
            return None
        primitive = self._static_atob_exact_primitive(node, scope)
        if primitive is not None:
            return self._static_atob_primitive_truthiness(primitive)
        node_type = node.get("type")
        if node_type == "Literal":
            value = node.get("value")
            if value is None or value is False:
                return False
            if value is True:
                return True
            if isinstance(value, (int, float)):
                return value != 0
            if isinstance(value, str):
                return bool(value)
            return None
        if node_type == "UnaryExpression" and node.get("operator") == "!":
            operand = self._static_truthiness(node.get("argument"), scope)
            return None if operand is None else not operand
        if node_type == "SequenceExpression":
            expressions = node.get("expressions", [])
            return (
                self._static_truthiness(expressions[-1], scope)
                if isinstance(expressions, list) and expressions
                else None
            )
        if node_type == "Identifier" and node.get("name") in {
            "undefined",
            "NaN",
        }:
            name = str(node.get("name"))
            if self._lookup_binding(name, scope) is None:
                return False
        return None

    def _static_nullishness(self, node: Any, scope: _Scope) -> bool | None:
        if not isinstance(node, dict):
            return None
        primitive = self._static_atob_exact_primitive(node, scope)
        if primitive is not None:
            return self._static_atob_primitive_nullishness(primitive)
        node_type = node.get("type")
        if node_type == "Literal":
            return node.get("value") is None
        if node_type in {
            "ArrayExpression",
            "ArrowFunctionExpression",
            "ClassExpression",
            "FunctionExpression",
            "ObjectExpression",
            "TemplateLiteral",
        }:
            return False
        if node_type == "UnaryExpression" and node.get("operator") == "void":
            return True
        if node_type == "SequenceExpression":
            expressions = node.get("expressions", [])
            return (
                self._static_nullishness(expressions[-1], scope)
                if isinstance(expressions, list) and expressions
                else None
            )
        if node_type == "Identifier":
            name = node.get("name")
            if name == "undefined" and self._lookup_binding("undefined", scope) is None:
                return True
        return None

    def _statement_always_abrupt(
        self,
        node: Any,
        scope: _Scope,
    ) -> bool:
        if not isinstance(node, dict):
            return False
        cached = self.statement_abrupt_cache.get(id(node))
        if cached is not None:
            return cached
        result = self._compute_statement_always_abrupt(node, scope)
        self.statement_abrupt_cache[id(node)] = result
        return result

    def _expression_always_throws_invalid_eval(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int = 0,
    ) -> bool:
        if not isinstance(node, dict) or depth > _MAX_STATIC_RESOLVE_DEPTH:
            return False
        local_scope = self.node_scopes.get(id(node), scope)
        node_type = node.get("type")
        if node_type == "CallExpression":
            if self._expression_always_throws_invalid_atob(
                node,
                local_scope,
            ):
                return True
            eval_analysis = self._eval_call_analysis(node, local_scope)
            if eval_analysis is not None and "normal" not in eval_analysis[1].completion_outcomes:
                return True
            if node.get("optional"):
                return False
            ordered = [node.get("callee"), *(node.get("arguments") or [])]
            return any(
                self._expression_always_throws_invalid_eval(
                    child,
                    local_scope,
                    depth=depth + 1,
                )
                for child in ordered
            )
        if node_type == "NewExpression":
            ordered = [node.get("callee"), *(node.get("arguments") or [])]
            return any(
                self._expression_always_throws_invalid_eval(
                    child,
                    local_scope,
                    depth=depth + 1,
                )
                for child in ordered
            )
        if node_type == "SequenceExpression":
            return any(
                self._expression_always_throws_invalid_eval(
                    child,
                    local_scope,
                    depth=depth + 1,
                )
                for child in node.get("expressions", []) or []
            )
        if node_type == "LogicalExpression":
            left = node.get("left")
            if self._expression_always_throws_invalid_eval(
                left,
                local_scope,
                depth=depth + 1,
            ):
                return True
            operator = node.get("operator")
            right_is_required = (
                operator == "&&"
                and self._static_truthiness(left, local_scope) is True
                or operator == "||"
                and self._static_truthiness(left, local_scope) is False
                or operator == "??"
                and self._static_nullishness(left, local_scope) is True
            )
            return bool(
                right_is_required
                and self._expression_always_throws_invalid_eval(
                    node.get("right"),
                    local_scope,
                    depth=depth + 1,
                )
            )
        if node_type == "ConditionalExpression":
            test = node.get("test")
            if self._expression_always_throws_invalid_eval(
                test,
                local_scope,
                depth=depth + 1,
            ):
                return True
            truthiness = self._static_truthiness(test, local_scope)
            if truthiness is True:
                return self._expression_always_throws_invalid_eval(
                    node.get("consequent"),
                    local_scope,
                    depth=depth + 1,
                )
            if truthiness is False:
                return self._expression_always_throws_invalid_eval(
                    node.get("alternate"),
                    local_scope,
                    depth=depth + 1,
                )
            return bool(
                self._expression_always_throws_invalid_eval(
                    node.get("consequent"),
                    local_scope,
                    depth=depth + 1,
                )
                and self._expression_always_throws_invalid_eval(
                    node.get("alternate"),
                    local_scope,
                    depth=depth + 1,
                )
            )
        if node_type in {"BinaryExpression", "AssignmentExpression"}:
            return any(
                self._expression_always_throws_invalid_eval(
                    node.get(key),
                    local_scope,
                    depth=depth + 1,
                )
                for key in ("left", "right")
            )
        if node_type == "MemberExpression":
            return bool(
                self._expression_always_throws_invalid_eval(
                    node.get("object"),
                    local_scope,
                    depth=depth + 1,
                )
                or node.get("computed")
                and self._expression_always_throws_invalid_eval(
                    node.get("property"),
                    local_scope,
                    depth=depth + 1,
                )
            )
        if node_type == "ArrayExpression":
            return any(
                self._expression_always_throws_invalid_eval(
                    child,
                    local_scope,
                    depth=depth + 1,
                )
                for child in node.get("elements", []) or []
            )
        if node_type == "ObjectExpression":
            return any(
                self._expression_always_throws_invalid_eval(
                    child,
                    local_scope,
                    depth=depth + 1,
                )
                for child in node.get("properties", []) or []
            )
        if node_type == "Property":
            return bool(
                node.get("computed")
                and self._expression_always_throws_invalid_eval(
                    node.get("key"),
                    local_scope,
                    depth=depth + 1,
                )
                or self._expression_always_throws_invalid_eval(
                    node.get("value"),
                    local_scope,
                    depth=depth + 1,
                )
            )
        if node_type == "TemplateLiteral":
            return any(
                self._expression_always_throws_invalid_eval(
                    child,
                    local_scope,
                    depth=depth + 1,
                )
                for child in node.get("expressions", []) or []
            )
        if node_type == "TaggedTemplateExpression":
            return bool(
                self._expression_always_throws_invalid_eval(
                    node.get("tag"),
                    local_scope,
                    depth=depth + 1,
                )
                or self._expression_always_throws_invalid_eval(
                    node.get("quasi"),
                    local_scope,
                    depth=depth + 1,
                )
            )
        wrapper_key = {
            "AwaitExpression": "argument",
            "ChainExpression": "expression",
            "ParenthesizedExpression": "expression",
            "SpreadElement": "argument",
            "TSAsExpression": "expression",
            "TSNonNullExpression": "expression",
            "TypeCastExpression": "expression",
            "UnaryExpression": "argument",
            "UpdateExpression": "argument",
            "YieldExpression": "argument",
        }.get(str(node_type))
        return bool(
            wrapper_key is not None
            and self._expression_always_throws_invalid_eval(
                node.get(wrapper_key),
                local_scope,
                depth=depth + 1,
            )
        )

    def _expression_always_throws_invalid_atob(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> bool:
        if node.get("optional"):
            return False
        callee = self._unwrap_parenthesized(node.get("callee"))
        if not isinstance(callee, dict):
            return False
        if callee.get("type") == "Identifier":
            if callee.get("name") != "atob" or self._lookup_binding("atob", scope) is not None:
                return False
        elif not (
            callee.get("type") == "MemberExpression"
            and not callee.get("optional")
            and self._resolved_member_name(callee, scope) == "atob"
            and self._is_global_host(callee.get("object"), scope)
        ):
            return False
        call_start = self._range_start(node)
        for prior in self.nodes:
            if (
                prior is node
                or self._range_start(prior) >= call_start
                or id(prior) not in self.effect_reachable_node_ids
            ):
                continue
            prior_scope = self.node_scopes.get(id(prior), self.root_scope)
            prior_type = prior.get("type")
            if (
                prior_type == "AssignmentExpression"
                and self._is_global_atob_target(prior.get("left"), prior_scope)
                or prior_type == "UpdateExpression"
                and self._is_global_atob_target(prior.get("argument"), prior_scope)
                or prior_type == "UnaryExpression"
                and prior.get("operator") == "delete"
                and self._is_global_atob_target(prior.get("argument"), prior_scope)
            ):
                return False
        arguments = node.get("arguments")
        if not isinstance(arguments, list) or not arguments:
            return False
        argument = arguments[0]
        if not isinstance(argument, dict) or argument.get("type") == "SpreadElement":
            return False
        resolved = self._resolve(
            argument,
            scope,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if resolved is None:
            return False
        return (
            decode_browser_atob(
                resolved.value,
                max_input_chars=_MAX_STATIC_VALUE_LENGTH,
                max_output_chars=_MAX_STATIC_VALUE_LENGTH,
            ).status
            == "invalid"
        )

    def _compute_statement_always_abrupt(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> bool:
        node_type = node.get("type")
        if node_type in {
            "BreakStatement",
            "ContinueStatement",
            "ReturnStatement",
            "ThrowStatement",
        }:
            return True
        if node_type == "ExpressionStatement":
            return self._expression_always_throws_invalid_eval(
                node.get("expression"),
                scope,
            )
        if node_type == "VariableDeclaration":
            return any(
                isinstance(declaration, dict)
                and self._expression_always_throws_invalid_eval(
                    declaration.get("init"),
                    scope,
                )
                for declaration in node.get("declarations", []) or []
            )
        if node_type == "BlockStatement":
            body = node.get("body", [])
            return bool(
                isinstance(body, list)
                and any(self._statement_always_abrupt(statement, scope) for statement in body)
            )
        if node_type == "IfStatement":
            if self._expression_always_throws_invalid_eval(
                node.get("test"),
                scope,
            ):
                return True
            truthiness = self._static_truthiness(node.get("test"), scope)
            if truthiness is True:
                return self._statement_always_abrupt(
                    node.get("consequent"),
                    scope,
                )
            if truthiness is False:
                return self._statement_always_abrupt(
                    node.get("alternate"),
                    scope,
                )
            return bool(
                node.get("alternate") is not None
                and self._statement_always_abrupt(
                    node.get("consequent"),
                    scope,
                )
                and self._statement_always_abrupt(
                    node.get("alternate"),
                    scope,
                )
            )
        if node_type == "TryStatement":
            finalizer = node.get("finalizer")
            if self._statement_always_abrupt(finalizer, scope):
                return True
            block_abrupt = self._statement_always_abrupt(
                node.get("block"),
                scope,
            )
            handler = node.get("handler")
            return bool(
                block_abrupt
                and isinstance(handler, dict)
                and self._statement_always_abrupt(
                    handler.get("body"),
                    scope,
                )
            )
        return False

    @staticmethod
    def _known_empty_iterable(node: Any) -> bool:
        return bool(
            isinstance(node, dict)
            and (
                (node.get("type") == "ArrayExpression" and not node.get("elements"))
                or (node.get("type") == "ObjectExpression" and not node.get("properties"))
                or (node.get("type") == "Literal" and node.get("value") == "")
            )
        )

    def _for_body_may_execute(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> bool:
        test = node.get("test")
        if test is None:
            return True
        truthiness = self._static_truthiness(test, scope)
        if truthiness is not None:
            return truthiness
        init = node.get("init")
        if (
            not isinstance(init, dict)
            or init.get("type") != "VariableDeclaration"
            or not isinstance(test, dict)
            or test.get("type") != "BinaryExpression"
        ):
            return True
        declarations = init.get("declarations", [])
        if not isinstance(declarations, list) or len(declarations) != 1:
            return True
        declaration = declarations[0]
        left = test.get("left")
        right = test.get("right")
        if (
            not isinstance(declaration, dict)
            or not isinstance(left, dict)
            or not isinstance(right, dict)
            or left.get("type") != "Identifier"
            or right.get("type") != "Literal"
        ):
            return True
        identifier = declaration.get("id")
        initial = declaration.get("init")
        if (
            not isinstance(identifier, dict)
            or identifier.get("type") != "Identifier"
            or identifier.get("name") != left.get("name")
            or not isinstance(initial, dict)
            or initial.get("type") != "Literal"
        ):
            return True
        initial_value = initial.get("value")
        bound = right.get("value")
        if not isinstance(initial_value, (int, float)) or not isinstance(bound, (int, float)):
            return True
        operator = test.get("operator")
        comparisons: dict[str, bool] = {
            "<": initial_value < bound,
            "<=": initial_value <= bound,
            ">": initial_value > bound,
            ">=": initial_value >= bound,
            "==": initial_value == bound,
            "===": initial_value == bound,
            "!=": initial_value != bound,
            "!==": initial_value != bound,
        }
        return comparisons.get(str(operator), True)

    def _visit_conditional_expression(
        self,
        node: dict[str, Any],
        scope: _Scope,
        depth: int,
        *,
        effects_reachable: bool,
        effect_prefix: tuple[int, int, int] | None,
    ) -> None:
        node_type = node.get("type")
        if node_type == "LogicalExpression":
            left = node.get("left")
            right = node.get("right")
            self._visit(
                left,
                scope,
                node,
                depth=depth + 1,
                effects_reachable=effects_reachable,
                effect_prefix=effect_prefix,
            )
            left_throws = self._expression_always_throws_invalid_eval(
                left,
                scope,
            )
            truthiness = self._static_truthiness(left, scope)
            operator = node.get("operator")
            right_reachable = effects_reachable and not left_throws
            if operator == "&&" and truthiness is False:
                right_reachable = False
            elif operator == "||" and truthiness is True:
                right_reachable = False
            elif operator == "??" and self._static_nullishness(left, scope) is False:
                right_reachable = False
            self._visit(
                right,
                scope,
                node,
                depth=depth + 1,
                effects_reachable=right_reachable,
                effect_prefix=effect_prefix,
            )
            return
        test = node.get("test")
        self._visit(
            test,
            scope,
            node,
            depth=depth + 1,
            effects_reachable=effects_reachable,
            effect_prefix=effect_prefix,
        )
        test_throws = self._expression_always_throws_invalid_eval(
            test,
            scope,
        )
        truthiness = self._static_truthiness(test, scope)
        self._visit(
            node.get("consequent"),
            scope,
            node,
            depth=depth + 1,
            effects_reachable=(effects_reachable and not test_throws and truthiness is not False),
            effect_prefix=effect_prefix,
        )
        self._visit(
            node.get("alternate"),
            scope,
            node,
            depth=depth + 1,
            effects_reachable=(effects_reachable and not test_throws and truthiness is not True),
            effect_prefix=effect_prefix,
        )

    def _nearest_function_scope(self, scope: _Scope) -> _Scope:
        current = scope
        while current.parent is not None and current.kind not in {"program", "function"}:
            current = current.parent
        return current

    def _nearest_var_scope(self, scope: _Scope) -> _Scope:
        current = scope
        while current.parent is not None and current.kind not in {
            "program",
            "function",
            "function_body",
            "static_block",
        }:
            current = current.parent
        return current

    def _declare_pattern(
        self,
        pattern: Any,
        scope: _Scope,
        *,
        kind: str,
        init: dict[str, Any] | None,
    ) -> None:
        if not isinstance(pattern, dict):
            return
        if pattern.get("type") == "AssignmentPattern":
            self._declare_pattern(
                pattern.get("left"),
                scope,
                kind=kind,
                init=init,
            )
            return
        if pattern.get("type") == "ObjectPattern" and isinstance(init, dict):
            for prop in pattern.get("properties", []):
                if not isinstance(prop, dict):
                    continue
                if prop.get("type") == "RestElement":
                    self._declare_pattern(
                        prop.get("argument"),
                        scope,
                        kind=kind,
                        init=None,
                    )
                    continue
                property_name = _static_property_name(prop)
                target = prop.get("value")
                if property_name is None or not isinstance(target, dict):
                    self._declare_pattern(
                        target,
                        scope,
                        kind=kind,
                        init=None,
                    )
                    continue
                synthetic_member: dict[str, Any] = {
                    "type": "MemberExpression",
                    "computed": True,
                    "object": init,
                    "property": {
                        "type": "Literal",
                        "value": property_name,
                    },
                }
                if isinstance(init.get("range"), list):
                    synthetic_member["range"] = list(init["range"])
                if isinstance(init.get("loc"), dict):
                    synthetic_member["loc"] = init["loc"]
                self._declare_pattern(
                    target,
                    scope,
                    kind=kind,
                    init=synthetic_member,
                )
            return
        names = self._pattern_names(pattern)
        declaration_start = self._range_start(pattern)
        for name in names:
            existing = scope.bindings.get(name)
            binding = _Binding(
                kind=kind,
                init=init if pattern.get("type") == "Identifier" and len(names) == 1 else None,
                scope=scope,
                declaration_start=declaration_start,
                declaration_node=self._pattern_identifier_node(pattern, name),
            )
            if existing is not None:
                existing.mutable = True
                existing.init = None
            else:
                scope.bindings[name] = binding

    def _pattern_identifier_node(
        self,
        pattern: dict[str, Any],
        name: str,
    ) -> dict[str, Any] | None:
        match: dict[str, Any] | None = None
        stack: list[Any] = [pattern]
        work = 0
        while stack:
            current = stack.pop()
            if not isinstance(current, dict):
                continue
            work += 1
            if work > _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
                return None
            node_type = current.get("type")
            if node_type == "Identifier":
                if current.get("name") != name:
                    continue
                if match is not None:
                    return None
                match = current
            elif node_type == "RestElement":
                stack.append(current.get("argument"))
            elif node_type == "AssignmentPattern":
                stack.append(current.get("left"))
            elif node_type == "ArrayPattern":
                stack.extend(reversed(current.get("elements", [])))
            elif node_type == "ObjectPattern":
                for prop in reversed(current.get("properties", [])):
                    if isinstance(prop, dict):
                        stack.append(prop.get("value") or prop.get("argument"))
        return match

    def _exact_ast_parent_edge(
        self,
        child: dict[str, Any],
    ) -> tuple[dict[str, Any], str, int | None] | None:
        parent = self.parents.get(id(child))
        if not isinstance(parent, dict):
            parent = self.static_atob_declarator_parents.get(id(child))
        if not isinstance(parent, dict):
            return None
        match: tuple[dict[str, Any], str, int | None] | None = None
        for field_name, value in parent.items():
            if value is child:
                if match is not None:
                    return None
                match = (parent, field_name, None)
                continue
            if not isinstance(value, list):
                continue
            for index, candidate in enumerate(value):
                if candidate is not child:
                    continue
                if match is not None:
                    return None
                match = (parent, field_name, index)
        return match

    def _ast_identity_path(
        self,
        node: dict[str, Any],
        owner: dict[str, Any],
    ) -> tuple[tuple[int, str, int | None], ...] | None:
        current = node
        path: list[tuple[int, str, int | None]] = []
        seen = {id(current)}
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            if current is owner:
                return tuple(path)
            edge = self._exact_ast_parent_edge(current)
            if edge is None:
                return None
            parent, field_name, index = edge
            parent_id = id(parent)
            if parent_id in seen:
                return None
            seen.add(parent_id)
            path.append((parent_id, field_name, index))
            current = parent
        return None

    def _static_atob_occurrence(
        self,
        binding: _Binding,
        use_node: dict[str, Any],
        use_scope: _Scope,
    ) -> _StaticAtobOccurrence | None:
        declaration_node = binding.declaration_node
        use_name = use_node.get("name")
        if (
            not isinstance(declaration_node, dict)
            or use_node.get("type") != "Identifier"
            or not isinstance(use_name, str)
            or self._lookup_binding(use_name, use_scope) is not binding
        ):
            return None
        execution_scope = self._nearest_function_scope(use_scope)
        if self._nearest_function_scope(binding.scope) is not execution_scope:
            return None
        owner = (
            self.root
            if execution_scope is self.root_scope
            else self.function_scope_nodes.get(id(execution_scope))
        )
        if not isinstance(owner, dict):
            return None
        declaration_path = self._ast_identity_path(declaration_node, owner)
        use_path = self._ast_identity_path(use_node, owner)
        if declaration_path is None or use_path is None:
            return None
        return _StaticAtobOccurrence(
            binding,
            declaration_node,
            use_node,
            execution_scope,
            declaration_path,
            use_path,
        )

    def _pattern_names(self, pattern: dict[str, Any]) -> tuple[str, ...]:
        names: list[str] = []
        stack: list[Any] = [pattern]
        while stack and len(names) < 256:
            current = stack.pop()
            if not isinstance(current, dict):
                continue
            node_type = current.get("type")
            if node_type == "Identifier":
                name = current.get("name")
                if isinstance(name, str):
                    names.append(name)
            elif node_type == "RestElement":
                stack.append(current.get("argument"))
            elif node_type == "AssignmentPattern":
                stack.append(current.get("left"))
            elif node_type == "ArrayPattern":
                stack.extend(current.get("elements", []))
            elif node_type == "ObjectPattern":
                for prop in current.get("properties", []):
                    if isinstance(prop, dict):
                        stack.append(prop.get("value") or prop.get("argument"))
        return tuple(names)

    def _mark_writes(self) -> None:
        written_bindings: set[_Binding] = set()
        for node in self.nodes:
            if id(node) not in self.effect_reachable_node_ids:
                continue
            node_type = node.get("type")
            target: Any = None
            if node_type == "AssignmentExpression":
                target = node.get("left")
            elif node_type == "UpdateExpression":
                target = node.get("argument")
            elif node_type in {"ForInStatement", "ForOfStatement"}:
                left = node.get("left")
                if isinstance(left, dict) and left.get("type") != "VariableDeclaration":
                    target = left
            if not isinstance(target, dict):
                continue
            scope = self.node_scopes.get(id(node), self.root_scope)
            execution_scope = self._nearest_function_scope(scope)
            position = self._effect_position(node, at_end=True)
            for name in self._pattern_names(target):
                binding = self._lookup_binding(name, scope)
                if binding is not None:
                    binding.writes.append((execution_scope, position))
                    binding.write_nodes.append(node)
                    written_bindings.add(binding)
        for binding in written_bindings:
            positions_by_scope: dict[int, list[_EffectPosition]] = {}
            for write_scope, write_position in binding.writes:
                positions_by_scope.setdefault(id(write_scope), []).append(write_position)
            binding.write_positions_by_scope = {
                scope_id: tuple(sorted(positions))
                for scope_id, positions in positions_by_scope.items()
            }

    def _binding_is_stable_at(
        self,
        binding: _Binding,
        node: dict[str, Any],
        scope: _Scope,
    ) -> bool:
        if (
            binding.mutable
            or binding.init is None
            or binding.declaration_start >= self._range_start(node)
        ):
            return False
        return not self._binding_has_prior_write(binding, node, scope)

    def _binding_has_prior_write(
        self,
        binding: _Binding,
        node: dict[str, Any],
        scope: _Scope,
    ) -> bool:
        use_scope = self._nearest_function_scope(scope)
        use_position = self._effect_position(node, at_end=False)
        positions = binding.write_positions_by_scope.get(id(use_scope), ())
        return bool(bisect_left(positions, use_position))

    def _binding_has_prior_write_frame(
        self,
        binding: _Binding,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        return self._effect_nodes_occur_before(
            tuple(binding.write_nodes),
            node,
            scope,
            frame,
        )

    def _binding_is_stable_at_frame(
        self,
        binding: _Binding,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        return bool(
            binding.init is not None
            and binding.declaration_start < self._range_start(node)
            and not self._binding_has_prior_write_frame(
                binding,
                node,
                scope,
                frame,
            )
        )

    def _effect_is_linear_in_execution_scope(
        self,
        node: dict[str, Any],
        execution_scope: _Scope,
    ) -> bool:
        """Accept only writes whose execution is not guarded by a branch or iteration."""
        current = node
        function_node = self.function_scope_nodes.get(id(execution_scope))
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict) or parent is function_node or parent is self.root:
                return True
            parent_type = parent.get("type")
            if parent_type in {
                "CatchClause",
                "ConditionalExpression",
                "DoWhileStatement",
                "ForInStatement",
                "ForOfStatement",
                "ForStatement",
                "IfStatement",
                "LogicalExpression",
                "SwitchCase",
                "TryStatement",
                "WhileStatement",
            }:
                return False
            current = parent
        self.execution_graph_depth_cap_hit = True
        return False

    def _continuation_consumer_is_single_occurrence(
        self,
        node: dict[str, Any],
        execution_scope: _Scope,
    ) -> bool:
        current = node
        function_node = self.function_scope_nodes.get(id(execution_scope))
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict) or parent is function_node or parent is self.root:
                return True
            if parent.get("type") in {
                "ConditionalExpression",
                "DoWhileStatement",
                "ForInStatement",
                "ForOfStatement",
                "ForStatement",
                "IfStatement",
                "LogicalExpression",
                "SwitchCase",
                "WhileStatement",
            }:
                return False
            current = parent
        self.execution_graph_depth_cap_hit = True
        return False

    def _exact_binding_value_before(
        self,
        binding: _Binding,
        use_node: dict[str, Any],
        use_scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> tuple[dict[str, Any], _Scope] | None:
        """Return the last exact linear initializer/write for one binding occurrence."""
        execution_scope = self._nearest_function_scope(use_scope)
        cutoff = self._effect_position(use_node, at_end=False)
        candidates: list[tuple[_EffectPosition, dict[str, Any], _Scope]] = []
        if isinstance(binding.init, dict) and binding.declaration_start < self._range_start(
            use_node
        ):
            candidates.append(
                (self._effect_position(binding.init, at_end=True), binding.init, binding.scope)
            )
        for write in binding.write_nodes:
            write_scope = self.node_scopes.get(id(write), self.root_scope)
            if self._nearest_function_scope(write_scope) is not execution_scope:
                if self._effect_nodes_occur_before((write,), use_node, use_scope, frame):
                    return None
                continue
            if not self._frame_executes_node(frame, write):
                continue
            position = self._effect_position(write, at_end=True)
            if position >= cutoff:
                continue
            if not self._effect_is_linear_in_execution_scope(write, execution_scope):
                return None
            left = write.get("left")
            right = write.get("right")
            left_name = left.get("name") if isinstance(left, dict) else None
            if (
                write.get("type") != "AssignmentExpression"
                or write.get("operator") != "="
                or not isinstance(left_name, str)
                or self._lookup_binding(left_name, write_scope) is not binding
                or not isinstance(right, dict)
            ):
                return None
            candidates.append((position, right, write_scope))
        if not candidates:
            return None
        _position, value, value_scope = max(candidates, key=lambda item: item[0])
        return value, value_scope

    def _binding_is_lexically_uninitialized_at(
        self,
        binding: _Binding,
        node: dict[str, Any],
        scope: _Scope,
    ) -> bool:
        if binding.declaration_start >= self._range_start(node):
            return True
        if binding.kind not in {"const", "let"} or not isinstance(binding.init, dict):
            return False
        init_start, init_end = self._node_range(binding.init)
        use_start = self._range_start(node)
        return bool(
            init_start <= use_start < init_end
            and self._nearest_function_scope(scope) is self._nearest_function_scope(binding.scope)
        )

    def _identifier_is_lexically_uninitialized(
        self,
        node: Any,
        scope: _Scope,
    ) -> bool:
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        name = node.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        return bool(
            binding is not None
            and self._binding_is_lexically_uninitialized_at(binding, node, scope)
        )

    def _lookup_binding(self, name: str, scope: _Scope) -> _Binding | None:
        current: _Scope | None = scope
        while current is not None:
            binding = current.bindings.get(name)
            if binding is not None:
                return binding
            if current.dynamic_object_environment:
                return _Binding(
                    kind="dynamic",
                    init=None,
                    scope=current,
                    declaration_start=-1,
                    mutable=True,
                )
            current = current.parent
        return None

    @staticmethod
    def _member_name(node: Any) -> str | None:
        if not isinstance(node, dict) or node.get("type") != "MemberExpression":
            return None
        prop = node.get("property")
        if not isinstance(prop, dict):
            return None
        if not node.get("computed") and prop.get("type") == "Identifier":
            name = prop.get("name")
            return name if isinstance(name, str) else None
        if prop.get("type") == "Literal":
            value = prop.get("value")
            return value if isinstance(value, str) else None
        return None

    def _resolved_member_name(
        self,
        node: Any,
        scope: _Scope,
    ) -> str | None:
        static_name = self._member_name(node)
        if static_name is not None:
            return static_name
        if not isinstance(node, dict) or node.get("type") != "MemberExpression":
            return None
        prop = node.get("property")
        if not node.get("computed") or not isinstance(prop, dict):
            return None
        resolved = self._resolve(
            prop,
            scope,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        return resolved.value if resolved is not None else None

    def _is_global_host(self, node: Any, scope: _Scope) -> bool:
        return self._resolve_global_host(
            node,
            scope,
            depth=0,
            budget=[0],
            resolving=set(),
        )

    def _resolve_global_host(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> bool:
        if not isinstance(node, dict):
            return False
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return False
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return False

        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._resolve_global_host(
                node.get("expression"),
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions", [])
            if not isinstance(expressions, list) or not expressions:
                return False
            return self._resolve_global_host(
                expressions[-1],
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "MemberExpression":
            return bool(
                self._resolved_member_name(node, scope) == "window"
                and self._resolve_global_host(
                    node.get("object"),
                    scope,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            )
        if node_type != "Identifier":
            return False

        name = node.get("name")
        if not isinstance(name, str):
            return False
        binding = self._lookup_binding(name, scope)
        if binding is None:
            return name in _ATOB_GLOBAL_HOSTS
        if (
            binding.kind not in {"const", "let", "var"}
            or not self._binding_is_stable_at(binding, node, scope)
            or id(binding) in resolving
        ):
            return False

        resolving.add(id(binding))
        try:
            return self._resolve_global_host(
                binding.init,
                binding.scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    def _atob_frame_state_key(
        self,
        frame: _AtobInvocationFrame | None,
    ) -> tuple[Any, ...]:
        if frame is None:
            return ()
        return self.atob_frame_semantic_keys.get(id(frame), ("frame", id(frame)))

    @staticmethod
    def _join_atob_receiver_state(
        left: _AtobReceiverState,
        right: _AtobReceiverState,
    ) -> _AtobReceiverState:
        return left if left == right else "ambiguous"

    @staticmethod
    def _join_atob_bound_receivers(
        left: _AtobBoundReceiverAlternatives,
        right: _AtobBoundReceiverAlternatives,
    ) -> _AtobBoundReceiverAlternatives:
        return left | right

    @staticmethod
    def _custom_static_atob_binding_state() -> _StaticAtobBindingState:
        return _StaticAtobBindingState(
            "custom",
            bound_receivers=_ATOB_UNBOUND_RECEIVER,
            may_be_native=False,
            truthiness=True,
            nullishness=False,
        )

    @staticmethod
    def _noncallable_static_atob_binding_state(
        *,
        truthiness: bool | None,
        nullishness: bool | None,
        primitive: _StaticAtobPrimitive | None = None,
    ) -> _StaticAtobBindingState:
        return _StaticAtobBindingState(
            "noncallable",
            bound_receivers=_ATOB_UNBOUND_RECEIVER,
            may_be_native=False,
            truthiness=truthiness,
            nullishness=nullishness,
            primitive=primitive,
        )

    @staticmethod
    def _static_atob_primitive_truthiness(
        primitive: _StaticAtobPrimitive,
    ) -> bool:
        kind, value = primitive
        if kind in {"undefined", "null"}:
            return False
        if kind == "boolean":
            return value is True
        if kind == "number":
            return bool(value)
        return bool(value)

    @staticmethod
    def _static_atob_primitive_nullishness(
        primitive: _StaticAtobPrimitive,
    ) -> bool:
        return primitive[0] in {"undefined", "null"}

    def _static_atob_primitive_state(
        self,
        primitive: _StaticAtobPrimitive,
    ) -> _StaticAtobBindingState:
        return self._noncallable_static_atob_binding_state(
            truthiness=self._static_atob_primitive_truthiness(primitive),
            nullishness=self._static_atob_primitive_nullishness(primitive),
            primitive=primitive,
        )

    @staticmethod
    def _static_atob_literal_primitive(
        value: Any,
    ) -> _StaticAtobPrimitive | None:
        if value is None:
            return ("null", None)
        if type(value) is bool:
            return ("boolean", value)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            try:
                number = float(value)
            except (OverflowError, ValueError):
                return None
            return ("number", number) if math.isfinite(number) else None
        if isinstance(value, str) and len(value) <= _MAX_STATIC_VALUE_LENGTH:
            return ("string", value)
        return None

    def _static_atob_exact_primitive(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int = 0,
        resolving: set[int] | None = None,
    ) -> _StaticAtobPrimitive | None:
        if not isinstance(node, dict) or depth > _MAX_STATIC_RESOLVE_DEPTH:
            return None
        if resolving is None:
            resolving = set()
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._static_atob_exact_primitive(
                node.get("expression"),
                scope,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "Literal":
            if node.get("bigint") is not None:
                return None
            return self._static_atob_literal_primitive(node.get("value"))
        if node_type == "UnaryExpression":
            operator = node.get("operator")
            if operator == "void":
                return ("undefined", None)
            operand = self._static_atob_exact_primitive(
                node.get("argument"),
                scope,
                depth=depth + 1,
                resolving=resolving,
            )
            if operand is None:
                return None
            if operator == "!":
                return ("boolean", not self._static_atob_primitive_truthiness(operand))
            if operator in {"+", "-"} and operand[0] == "number":
                number = operand[1]
                if not isinstance(number, float):
                    return None
                result = number if operator == "+" else -number
                return ("number", result) if math.isfinite(result) else None
            return None
        if node_type == "TemplateLiteral":
            expressions = node.get("expressions")
            quasis = node.get("quasis")
            if not isinstance(expressions, list) or expressions:
                return None
            if not isinstance(quasis, list) or len(quasis) != 1:
                return None
            quasi = quasis[0]
            value = quasi.get("value") if isinstance(quasi, dict) else None
            cooked = value.get("cooked") if isinstance(value, dict) else None
            return (
                ("string", cooked)
                if isinstance(cooked, str) and len(cooked) <= _MAX_STATIC_VALUE_LENGTH
                else None
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return (
                self._static_atob_exact_primitive(
                    expressions[-1],
                    scope,
                    depth=depth + 1,
                    resolving=resolving,
                )
                if isinstance(expressions, list) and expressions
                else None
            )
        if node_type == "AssignmentExpression" and node.get("operator") == "=":
            return self._static_atob_exact_primitive(
                node.get("right"),
                scope,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "Identifier":
            name = node.get("name")
            identifier_binding = (
                self._lookup_binding(name, scope) if isinstance(name, str) else None
            )
            if name == "undefined" and identifier_binding is None:
                return ("undefined", None)
            if (
                identifier_binding is not None
                and identifier_binding.kind == "const"
                and not identifier_binding.mutable
                and not identifier_binding.write_nodes
                and isinstance(identifier_binding.init, dict)
                and identifier_binding.declaration_start < self._range_start(node)
                and id(identifier_binding) not in resolving
            ):
                resolving.add(id(identifier_binding))
                try:
                    return self._static_atob_exact_primitive(
                        identifier_binding.init,
                        identifier_binding.scope,
                        depth=depth + 1,
                        resolving=resolving,
                    )
                finally:
                    resolving.remove(id(identifier_binding))
        return None

    @staticmethod
    def _static_atob_updated_primitive(
        primitive: _StaticAtobPrimitive | None,
        operator: Any,
    ) -> _StaticAtobPrimitive | None:
        if primitive is None or primitive[0] != "number":
            return None
        value = primitive[1]
        if not isinstance(value, float) or operator not in {"++", "--"}:
            return None
        result = value + (1.0 if operator == "++" else -1.0)
        return ("number", result) if math.isfinite(result) else None

    @staticmethod
    def _static_atob_compound_primitive(
        left: _StaticAtobPrimitive | None,
        right: _StaticAtobPrimitive | None,
        operator: Any,
    ) -> _StaticAtobPrimitive | None:
        if left is None or right is None or operator != "+=":
            return None
        left_kind, left_value = left
        right_kind, right_value = right
        if (
            left_kind == "string"
            and right_kind == "string"
            and isinstance(left_value, str)
            and isinstance(right_value, str)
        ):
            string_result = left_value + right_value
            return (
                ("string", string_result)
                if len(string_result) <= _MAX_STATIC_VALUE_LENGTH
                else None
            )
        if (
            left_kind == "number"
            and right_kind == "number"
            and isinstance(left_value, float)
            and isinstance(right_value, float)
        ):
            number_result = left_value + right_value
            return ("number", number_result) if math.isfinite(number_result) else None
        return None

    @staticmethod
    def _abrupt_static_atob_binding_state(
        *,
        may_be_native: bool,
    ) -> _StaticAtobBindingState:
        return _StaticAtobBindingState(
            "ambiguous",
            bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
            may_be_native=may_be_native,
            reachable=False,
        )

    def _join_static_atob_binding_states(
        self,
        left: _StaticAtobBindingState,
        right: _StaticAtobBindingState,
    ) -> _StaticAtobBindingState:
        if not left.reachable:
            return right
        if not right.reachable:
            return left
        if left == right:
            return left
        if left.value == "native" and right.value == "native":
            return _StaticAtobBindingState(
                "native",
                left.capture if left.capture is not None else right.capture,
                self._join_atob_bound_receivers(
                    left.bound_receivers,
                    right.bound_receivers,
                ),
                may_be_native=True,
                truthiness=True,
                nullishness=False,
            )
        if left.value == "custom" and right.value == "custom":
            return self._custom_static_atob_binding_state()
        if left.value == "noncallable" and right.value == "noncallable":
            return self._noncallable_static_atob_binding_state(
                truthiness=(left.truthiness if left.truthiness == right.truthiness else None),
                nullishness=(left.nullishness if left.nullishness == right.nullishness else None),
                primitive=left.primitive if left.primitive == right.primitive else None,
            )
        return _StaticAtobBindingState(
            "ambiguous",
            bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
            may_be_native=left.may_be_native or right.may_be_native,
            truthiness=(left.truthiness if left.truthiness == right.truthiness else None),
            nullishness=(left.nullishness if left.nullishness == right.nullishness else None),
        )

    def _consume_atob_binding_state_work(self) -> bool:
        self.atob_binding_state_work += 1
        if not self._consume_degraded_replay_total_work():
            return False
        if self.atob_binding_state_work <= self.atob_trace_work_limit:
            return True
        self.atob_trace_work_limit_hit = True
        return False

    def _atob_binding_path_guard(
        self,
        node: dict[str, Any],
        scope: _Scope,
        *,
        record_depth_exhaustion: bool = True,
    ) -> tuple[tuple[int, bool], ...]:
        guard: dict[int, bool] = {}
        current = node
        current_scope = scope
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict):
                break
            parent_scope = self.node_scopes.get(id(parent), current_scope)
            parent_type = parent.get("type")
            if parent_type == "IfStatement" and (
                current is parent.get("consequent") or current is parent.get("alternate")
            ):
                if self._static_truthiness(parent.get("test"), parent_scope) is None:
                    guard[id(parent)] = current is parent.get("consequent")
            elif parent_type == "ConditionalExpression" and (
                current is parent.get("consequent") or current is parent.get("alternate")
            ):
                if self._static_truthiness(parent.get("test"), parent_scope) is None:
                    guard[id(parent)] = current is parent.get("consequent")
            elif parent_type == "LogicalExpression" and current is parent.get("right"):
                operator = parent.get("operator")
                left = parent.get("left")
                truthiness = self._static_truthiness(left, parent_scope)
                nullishness = self._static_nullishness(left, parent_scope)
                right_execution = (
                    truthiness is not False
                    if operator == "&&"
                    else truthiness is not True
                    if operator == "||"
                    else nullishness is not False
                    if operator == "??"
                    else True
                )
                right_definite = (
                    truthiness is True
                    if operator == "&&"
                    else truthiness is False
                    if operator == "||"
                    else nullishness is True
                    if operator == "??"
                    else False
                )
                if right_execution and not right_definite:
                    guard[id(parent)] = True
            elif parent_type in {"ForStatement", "WhileStatement"} and current is parent.get(
                "body"
            ):
                test = parent.get("test")
                if test is not None and self._static_truthiness(test, parent_scope) is None:
                    guard[id(parent)] = True
            elif parent_type in {"ForInStatement", "ForOfStatement"} and current is parent.get(
                "body"
            ):
                if not self._known_empty_iterable(parent.get("right")):
                    guard[id(parent)] = True
            elif parent_type == "SwitchCase":
                guard[id(parent)] = True
            elif parent_type == "CatchClause" and current is parent.get("body"):
                guard[id(parent)] = True
            if parent_type in {
                "ArrowFunctionExpression",
                "FunctionDeclaration",
                "FunctionExpression",
                "Program",
            }:
                break
            current = parent
            current_scope = parent_scope
        else:
            if record_depth_exhaustion:
                self.execution_graph_depth_cap_hit = True
        return tuple(sorted(guard.items()))

    def _static_atob_binding_value_state(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        resolving: set[int],
    ) -> _StaticAtobBindingState:
        if not isinstance(node, dict) or depth > _MAX_STATIC_RESOLVE_DEPTH:
            if depth > _MAX_STATIC_RESOLVE_DEPTH:
                self.resolve_depth_cap_hit = True
            return _StaticAtobBindingState(
                "ambiguous",
                bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
            )
        node_type = node.get("type")
        if node_type == "CallExpression":
            callee = node.get("callee")
            if (
                isinstance(callee, dict)
                and callee.get("type") == "MemberExpression"
                and self._identifier_is_lexically_uninitialized(
                    callee.get("object"),
                    scope,
                )
            ):
                self._record_no_normal_completion_expression(node)
                return self._abrupt_static_atob_binding_state(may_be_native=False)
        if node_type == "NewExpression":
            callee = node.get("callee")
            if isinstance(callee, dict) and callee.get("type") == "Identifier":
                name = callee.get("name")
                callee_binding = (
                    self._lookup_binding(name, scope) if isinstance(name, str) else None
                )
                if (
                    callee_binding is not None
                    and callee_binding.kind in {"const", "let", "var"}
                    and not self._static_atob_binding_state_before(
                        callee_binding,
                        callee,
                        scope,
                        frame,
                        resolving=resolving,
                    ).reachable
                ):
                    return self._abrupt_static_atob_binding_state(may_be_native=False)
        if node_type in {"CallExpression", "NewExpression"}:
            creation_frame = self._matching_call_frame(node, frame)
            if creation_frame is not None and self._callable_frame_definitely_abrupt(
                creation_frame
            ):
                self._record_no_normal_completion_expression(node)
                return self._abrupt_static_atob_binding_state(may_be_native=False)
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._static_atob_binding_value_state(
                node.get("expression"),
                scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return (
                self._static_atob_binding_value_state(
                    expressions[-1],
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
                if isinstance(expressions, list) and expressions
                else self._custom_static_atob_binding_state()
            )
        if node_type == "ConditionalExpression":
            truthiness = self._static_truthiness(node.get("test"), scope)
            if truthiness is not None:
                selected = node.get("consequent") if truthiness else node.get("alternate")
                return self._static_atob_binding_value_state(
                    selected,
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            left = self._static_atob_binding_value_state(
                node.get("consequent"),
                scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
            right = self._static_atob_binding_value_state(
                node.get("alternate"),
                scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
            return self._join_static_atob_binding_states(left, right)
        if node_type == "Identifier":
            name = node.get("name")
            binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
            if name == "undefined" and binding is None:
                return self._noncallable_static_atob_binding_state(
                    truthiness=False,
                    nullishness=True,
                    primitive=("undefined", None),
                )
            if binding is not None:
                iteration_state = self.static_atob_cfg_iteration_states.get(id(binding))
                if iteration_state is not None:
                    return iteration_state
            if binding is not None and binding.kind == "parameter":
                projection = self._parameter_projection(binding, frame)
                return (
                    self._static_atob_binding_value_state(
                        projection.node,
                        projection.scope,
                        projection.frame,
                        depth=depth + 1,
                        resolving=resolving,
                    )
                    if projection is not None
                    else _StaticAtobBindingState(
                        "ambiguous",
                        bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
                    )
                )
            if (
                binding is not None
                and binding.kind in {"const", "let", "var"}
                and id(binding) not in resolving
            ):
                return self._static_atob_binding_state_before(
                    binding,
                    node,
                    scope,
                    frame,
                    resolving=resolving,
                )
        primitive = self._static_atob_exact_primitive(
            node,
            scope,
            depth=depth,
            resolving=set(resolving),
        )
        if primitive is not None:
            return self._static_atob_primitive_state(primitive)
        capture = self._resolve_atob_intrinsic_capture(
            node,
            scope,
            depth=depth + 1,
            budget=[0],
            resolving=set(resolving),
            frame=frame,
            allow_array_member_snapshot=True,
        )
        if capture is not None:
            capture_scope, capture_position, capture_frame = capture
            value = self._atob_global_property_before_frame(
                self._nearest_function_scope(capture_scope),
                capture_position,
                capture_frame,
            ).value
            if value == "native":
                bound_receivers = self._atob_bound_receiver_alternatives(
                    node,
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=[0],
                    resolving=set(resolving),
                )
                return _StaticAtobBindingState(
                    "native",
                    capture,
                    (
                        bound_receivers
                        if bound_receivers is not None
                        else _ATOB_UNKNOWN_BOUND_RECEIVERS
                    ),
                    may_be_native=True,
                    truthiness=True,
                    nullishness=False,
                )
            if value == "custom":
                return self._custom_static_atob_binding_state()
            return _StaticAtobBindingState(
                "ambiguous",
                bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
                may_be_native=True,
            )
        if node_type in {"ArrowFunctionExpression", "FunctionExpression"}:
            return self._custom_static_atob_binding_state()
        if node_type == "UnaryExpression" and node.get("operator") == "void":
            return self._noncallable_static_atob_binding_state(
                truthiness=False,
                nullishness=True,
            )
        if node_type == "Literal":
            literal_value = node.get("value")
            if literal_value is None:
                truthiness = False
            elif isinstance(literal_value, bool):
                truthiness = literal_value
            elif isinstance(literal_value, (int, float)):
                truthiness = literal_value != 0 and not (
                    isinstance(literal_value, float) and math.isnan(literal_value)
                )
            elif isinstance(literal_value, str):
                truthiness = bool(literal_value)
            else:
                truthiness = None
            return self._noncallable_static_atob_binding_state(
                truthiness=truthiness,
                nullishness=literal_value is None,
            )
        if node_type in {
            "ArrayExpression",
            "ClassExpression",
            "NewExpression",
            "ObjectExpression",
        }:
            return self._noncallable_static_atob_binding_state(
                truthiness=True,
                nullishness=False,
            )
        if node_type == "TemplateLiteral":
            return self._noncallable_static_atob_binding_state(
                truthiness=None,
                nullishness=False,
            )
        return _StaticAtobBindingState(
            "ambiguous",
            bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
        )

    def _apply_static_atob_binding_write(
        self,
        before: _StaticAtobBindingState,
        binding: _Binding,
        write: dict[str, Any],
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
    ) -> _StaticAtobBindingState:
        if write.get("type") != "AssignmentExpression":
            return self._custom_static_atob_binding_state()
        target = write.get("left")
        write_scope = self.node_scopes.get(id(write), binding.scope)
        target_name = target.get("name") if isinstance(target, dict) else None
        if (
            not isinstance(target, dict)
            or target.get("type") != "Identifier"
            or not isinstance(target_name, str)
            or self._lookup_binding(target_name, write_scope) is not binding
            or write.get("operator") != "="
        ):
            return self._custom_static_atob_binding_state()
        value_node = write.get("right")
        if self._runtime_expression_always_throws_receiver(
            value_node,
            write_scope,
            frame,
            depth=0,
        ):
            return before
        if binding.kind == "const":
            return before
        if (
            isinstance(value_node, dict)
            and value_node.get("type") == "Identifier"
            and isinstance(value_node.get("name"), str)
            and self._lookup_binding(value_node["name"], write_scope) is binding
        ):
            return before
        return self._static_atob_binding_value_state(
            value_node,
            write_scope,
            frame,
            depth=0,
            resolving=resolving,
        )

    def _static_atob_cfg_condition_identity(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int = 0,
        resolving: set[int] | None = None,
    ) -> tuple[tuple[str, int], bool] | None:
        if not isinstance(node, dict) or depth > _MAX_STATIC_RESOLVE_DEPTH:
            return None
        if resolving is None:
            resolving = set()
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._static_atob_cfg_condition_identity(
                node.get("expression"),
                scope,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "UnaryExpression" and node.get("operator") == "!":
            nested = self._static_atob_cfg_condition_identity(
                node.get("argument"),
                scope,
                depth=depth + 1,
                resolving=resolving,
            )
            return (nested[0], not nested[1]) if nested is not None else None
        if node_type != "Identifier":
            return None
        name = node.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if (
            binding is None
            or binding.kind != "const"
            or binding.mutable
            or binding.write_nodes
            or not isinstance(binding.init, dict)
            or binding.declaration_start >= self._range_start(node)
            or id(binding) in resolving
        ):
            return None
        resolving.add(id(binding))
        try:
            aliased = self._static_atob_cfg_condition_identity(
                binding.init,
                binding.scope,
                depth=depth + 1,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))
        return aliased if aliased is not None else (("binding", id(binding)), True)

    def _static_atob_cfg_requires(
        self,
        binding: _Binding,
        writes: tuple[dict[str, Any], ...],
        use_node: dict[str, Any],
        use_scope: _Scope,
    ) -> bool:
        for write in writes:
            write_type = write.get("type")
            if write_type in {"ForInStatement", "ForOfStatement", "UpdateExpression"}:
                return True
            if write_type == "AssignmentExpression":
                left = write.get("left")
                if (
                    write.get("operator") != "="
                    or not isinstance(left, dict)
                    or left.get("type") != "Identifier"
                ):
                    return True
            current = write
            for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
                edge = self._exact_ast_parent_edge(current)
                if edge is None:
                    break
                parent = edge[0]
                parent_type = parent.get("type")
                parent_scope = self.node_scopes.get(id(parent), binding.scope)
                if parent_type in {
                    "DoWhileStatement",
                    "ForInStatement",
                    "ForOfStatement",
                    "ForStatement",
                    "SwitchCase",
                    "SwitchStatement",
                    "TryStatement",
                    "WhileStatement",
                }:
                    return True
                if parent_type == "IfStatement" and (
                    self._static_atob_cfg_condition_identity(
                        parent.get("test"),
                        parent_scope,
                    )
                    is not None
                ):
                    return True
                if parent_type in {
                    "ArrowFunctionExpression",
                    "FunctionDeclaration",
                    "FunctionExpression",
                    "Program",
                }:
                    break
                current = parent
        frontier = self._static_atob_cfg_occurrence_frontier(
            binding,
            use_node,
            use_scope,
        )
        if frontier is None:
            return False
        for statement in frontier.statements[frontier.declaration_index + 1 : frontier.use_index]:
            if self._static_atob_cfg_statement_is_known_true_loop(
                statement,
                binding.scope,
            ):
                return True

        current = use_node
        seen = {id(current)}
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            if current is frontier.use_statement:
                break
            edge = self._exact_ast_parent_edge(current)
            if edge is None:
                return False
            parent, field_name, index = edge
            if id(parent) in seen:
                return False
            seen.add(id(parent))
            if (
                isinstance(index, int)
                and field_name == "body"
                and parent.get("type") in {"BlockStatement", "Program"}
            ):
                statements = parent.get(field_name)
                if isinstance(statements, list):
                    for statement in statements[:index]:
                        if isinstance(
                            statement, dict
                        ) and self._static_atob_cfg_statement_is_known_true_loop(
                            statement,
                            self.node_scopes.get(id(statement), binding.scope),
                        ):
                            return True
            current = parent
        return False

    def _static_atob_cfg_statement_is_known_true_loop(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> bool:
        current = node
        seen = {id(current)}
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            if current.get("type") != "LabeledStatement":
                break
            body = current.get("body")
            if not isinstance(body, dict) or id(body) in seen:
                return False
            seen.add(id(body))
            current = body
        node_type = current.get("type")
        if node_type == "ForStatement" and current.get("test") is None:
            return True
        if node_type not in {"DoWhileStatement", "ForStatement", "WhileStatement"}:
            return False
        local_scope = self.node_scopes.get(id(current), scope)
        return self._static_truthiness(current.get("test"), local_scope) is True

    def _static_atob_cfg_statement_list_ancestors(
        self,
        node: dict[str, Any],
        owner: dict[str, Any],
    ) -> dict[int, tuple[int, dict[str, Any], str, int]]:
        ancestors: dict[int, tuple[int, dict[str, Any], str, int]] = {}
        current = node
        seen = {id(current)}
        for depth in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            if current is owner:
                return ancestors
            edge = self._exact_ast_parent_edge(current)
            if edge is None:
                return {}
            parent, field_name, index = edge
            parent_id = id(parent)
            if parent_id in seen:
                return {}
            seen.add(parent_id)
            parent_type = parent.get("type")
            if isinstance(index, int) and (
                parent_type in {"BlockStatement", "Program"}
                and field_name == "body"
                or parent_type == "SwitchCase"
                and field_name == "consequent"
            ):
                ancestors[parent_id] = (depth, parent, field_name, index)
            current = parent
        return {}

    def _static_atob_cfg_ancestor_ids(
        self,
        node: dict[str, Any],
        stop: dict[str, Any],
    ) -> frozenset[int] | None:
        current = node
        ancestors = {id(current)}
        seen = {id(current)}
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            if current is stop:
                return frozenset(ancestors)
            edge = self._exact_ast_parent_edge(current)
            if edge is None:
                return None
            parent = edge[0]
            if id(parent) in seen:
                return None
            seen.add(id(parent))
            ancestors.add(id(parent))
            current = parent
        return None

    def _static_atob_cfg_enclosing_declarator(
        self,
        declaration_node: dict[str, Any],
        statement: dict[str, Any],
    ) -> dict[str, Any] | None:
        current = declaration_node
        declarator: dict[str, Any] | None = None
        seen = {id(current)}
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            if current is statement:
                return declarator
            edge = self._exact_ast_parent_edge(current)
            if edge is None:
                return None
            parent = edge[0]
            if id(parent) in seen:
                return None
            seen.add(id(parent))
            if parent.get("type") == "VariableDeclarator":
                declarator = parent
            current = parent
        return None

    def _static_atob_cfg_occurrence_frontier(
        self,
        binding: _Binding,
        use_node: dict[str, Any],
        use_scope: _Scope,
    ) -> _StaticAtobCfgFrontier | None:
        occurrence = self._static_atob_occurrence(binding, use_node, use_scope)
        if occurrence is None:
            return None
        owner = (
            self.root
            if occurrence.execution_scope is self.root_scope
            else self.function_scope_nodes.get(id(occurrence.execution_scope))
        )
        if not isinstance(owner, dict):
            return None
        declaration_lists = self._static_atob_cfg_statement_list_ancestors(
            occurrence.declaration_node,
            owner,
        )
        use_lists = self._static_atob_cfg_statement_list_ancestors(
            occurrence.use_node,
            owner,
        )
        common_ids = declaration_lists.keys() & use_lists.keys()
        if not common_ids:
            return None
        common_id = min(
            common_ids,
            key=lambda candidate: (
                declaration_lists[candidate][0] + use_lists[candidate][0],
                max(declaration_lists[candidate][0], use_lists[candidate][0]),
            ),
        )
        _, list_owner, field_name, declaration_index = declaration_lists[common_id]
        _, use_list_owner, use_field_name, use_index = use_lists[common_id]
        if list_owner is not use_list_owner or field_name != use_field_name:
            return None
        raw_statements = list_owner.get(field_name)
        if (
            not isinstance(raw_statements, list)
            or not all(isinstance(statement, dict) for statement in raw_statements)
            or declaration_index > use_index
            or declaration_index >= len(raw_statements)
            or use_index >= len(raw_statements)
        ):
            return None
        statements = tuple(raw_statements)
        declaration_statement = statements[declaration_index]
        use_statement = statements[use_index]
        declarator = self._static_atob_cfg_enclosing_declarator(
            occurrence.declaration_node,
            declaration_statement,
        )
        use_ancestor_ids = self._static_atob_cfg_ancestor_ids(
            occurrence.use_node,
            use_statement,
        )
        if declarator is None or use_ancestor_ids is None:
            return None
        return _StaticAtobCfgFrontier(
            statements,
            declaration_statement,
            use_statement,
            declarator,
            declaration_index,
            use_index,
            use_ancestor_ids,
        )

    def _static_atob_cfg_deduplicate(
        self,
        paths: list[_StaticAtobCfgPath],
    ) -> list[_StaticAtobCfgPath]:
        deduplicated = list(dict.fromkeys(paths))
        if len(deduplicated) <= self.atob_trace_work_limit:
            return deduplicated
        self.atob_trace_work_limit_hit = True
        return []

    def _static_atob_cfg_branch(
        self,
        paths: list[_StaticAtobCfgPath],
        test: Any,
        scope: _Scope,
    ) -> tuple[list[_StaticAtobCfgPath], list[_StaticAtobCfgPath]]:
        truthiness = self._static_truthiness(test, scope)
        if truthiness is not None:
            return (paths, []) if truthiness else ([], paths)
        identity = self._static_atob_cfg_condition_identity(test, scope)
        truthy: list[_StaticAtobCfgPath] = []
        falsy: list[_StaticAtobCfgPath] = []
        for path in paths:
            if identity is None:
                truthy.append(path)
                falsy.append(path)
                continue
            key, positive = identity
            facts = dict(path.conditions)
            for branch_truth, target in ((True, truthy), (False, falsy)):
                required = branch_truth if positive else not branch_truth
                known = facts.get(key)
                if known is not None and known != required:
                    continue
                target.append(
                    _StaticAtobCfgPath(
                        path.state,
                        frozenset((*path.conditions, (key, required))),
                        path.semantic,
                    )
                )
        return (
            self._static_atob_cfg_deduplicate(truthy),
            self._static_atob_cfg_deduplicate(falsy),
        )

    def _static_atob_cfg_primitive(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int = 0,
        resolving: set[int] | None = None,
    ) -> object:
        if not isinstance(node, dict) or depth > _MAX_STATIC_RESOLVE_DEPTH:
            return _STATIC_ATOB_CFG_UNKNOWN
        if resolving is None:
            resolving = set()
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._static_atob_cfg_primitive(
                node.get("expression"),
                scope,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "Literal":
            value = node.get("value")
            return (type(value).__name__, value)
        if node_type == "UnaryExpression" and node.get("operator") == "void":
            return _STATIC_ATOB_CFG_UNDEFINED
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return (
                self._static_atob_cfg_primitive(
                    expressions[-1],
                    scope,
                    depth=depth + 1,
                    resolving=resolving,
                )
                if isinstance(expressions, list) and expressions
                else _STATIC_ATOB_CFG_UNKNOWN
            )
        if node_type == "AssignmentExpression" and node.get("operator") == "=":
            return self._static_atob_cfg_primitive(
                node.get("right"),
                scope,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "Identifier":
            name = node.get("name")
            binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
            if name == "undefined" and binding is None:
                return _STATIC_ATOB_CFG_UNDEFINED
            if (
                binding is not None
                and binding.kind == "const"
                and not binding.mutable
                and not binding.write_nodes
                and isinstance(binding.init, dict)
                and binding.declaration_start < self._range_start(node)
                and id(binding) not in resolving
            ):
                resolving.add(id(binding))
                try:
                    return self._static_atob_cfg_primitive(
                        binding.init,
                        binding.scope,
                        depth=depth + 1,
                        resolving=resolving,
                    )
                finally:
                    resolving.remove(id(binding))
        return _STATIC_ATOB_CFG_UNKNOWN

    def _static_atob_cfg_state_from_value(
        self,
        value: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
    ) -> _StaticAtobBindingState:
        if value is _STATIC_ATOB_CFG_UNDEFINED or value is None:
            return self._noncallable_static_atob_binding_state(
                truthiness=False,
                nullishness=True,
                primitive=("undefined", None),
            )
        if not isinstance(value, dict):
            return _StaticAtobBindingState(
                "ambiguous",
                bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
                may_be_native=True,
            )
        return self._static_atob_binding_value_state(
            value,
            scope,
            frame,
            depth=0,
            resolving=resolving,
        )

    @staticmethod
    def _static_atob_cfg_with_completion(
        semantic: _StaticAtobCfgSemantic,
        completion: _StaticAtobCfgCompletion,
        *,
        completion_target: _StaticAtobCfgCompletionTarget | None = None,
    ) -> _StaticAtobCfgSemantic:
        return _StaticAtobCfgSemantic(
            completion,
            semantic.kind,
            semantic.binding_state,
            semantic.elements,
            semantic.properties,
            semantic.complete,
            completion_target,
        )

    def _static_atob_cfg_unknown_semantic(
        self,
        *,
        completion: _StaticAtobCfgCompletion = "normal",
        binding_state: _StaticAtobBindingState | None = None,
    ) -> _StaticAtobCfgSemantic:
        return _StaticAtobCfgSemantic(
            completion,
            "unknown",
            binding_state
            if binding_state is not None
            else _StaticAtobBindingState(
                "ambiguous",
                bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
                may_be_native=True,
            ),
        )

    def _static_atob_cfg_semantic_state(
        self,
        semantic: _StaticAtobCfgSemantic,
    ) -> _StaticAtobBindingState:
        if semantic.binding_state is not None:
            return semantic.binding_state
        if semantic.kind in {"undefined", "null"}:
            return self._noncallable_static_atob_binding_state(
                truthiness=False,
                nullishness=True,
            )
        if semantic.kind in {"array", "object"}:
            return self._noncallable_static_atob_binding_state(
                truthiness=True,
                nullishness=False,
            )
        return _StaticAtobBindingState(
            "ambiguous",
            bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
            may_be_native=True,
        )

    @staticmethod
    def _static_atob_cfg_semantic_from_state(
        state: _StaticAtobBindingState,
    ) -> _StaticAtobCfgSemantic:
        primitive_kind = state.primitive[0] if state.primitive is not None else None
        kind: _StaticAtobCfgValueKind = (
            "undefined"
            if primitive_kind == "undefined"
            else "null"
            if primitive_kind == "null"
            else "non_null"
            if state.nullishness is False
            else "unknown"
        )
        return _StaticAtobCfgSemantic(
            "normal",
            kind,
            state,
            complete=state.primitive is not None,
        )

    def _static_atob_cfg_semantic_value(
        self,
        value: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        depth: int = 0,
        budget: list[int] | None = None,
    ) -> _StaticAtobCfgSemantic:
        if isinstance(value, _StaticAtobCfgSemantic):
            return self._static_atob_cfg_with_completion(value, "normal")
        if value is _STATIC_ATOB_CFG_UNDEFINED or value is None:
            return _StaticAtobCfgSemantic(
                "normal",
                "undefined",
                self._noncallable_static_atob_binding_state(
                    truthiness=False,
                    nullishness=True,
                    primitive=("undefined", None),
                ),
                complete=True,
            )
        if value is _STATIC_ATOB_CFG_UNKNOWN or not isinstance(value, dict):
            return self._static_atob_cfg_unknown_semantic()
        if budget is None:
            budget = [0]
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH or budget[0] > _MAX_STATIC_RESOLVE_NODES:
            if depth > _MAX_STATIC_RESOLVE_DEPTH:
                self.resolve_depth_cap_hit = True
            else:
                self.resolve_node_cap_hit = True
            return self._static_atob_cfg_unknown_semantic()

        local_scope = self.node_scopes.get(id(value), scope)
        node_type = value.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._static_atob_cfg_semantic_value(
                value.get("expression"),
                local_scope,
                frame,
                resolving=resolving,
                depth=depth + 1,
                budget=budget,
            )
        if node_type == "UnaryExpression" and value.get("operator") == "void":
            return self._static_atob_cfg_semantic_value(
                _STATIC_ATOB_CFG_UNDEFINED,
                local_scope,
                frame,
                resolving=resolving,
                depth=depth + 1,
                budget=budget,
            )
        if node_type == "Literal":
            literal = value.get("value")
            if literal is None:
                return _StaticAtobCfgSemantic(
                    "normal",
                    "null",
                    self._noncallable_static_atob_binding_state(
                        truthiness=False,
                        nullishness=True,
                    ),
                    complete=True,
                )
            return _StaticAtobCfgSemantic(
                "normal",
                "non_null",
                self._static_atob_cfg_state_from_value(
                    value,
                    local_scope,
                    frame,
                    resolving=resolving,
                ),
                complete=True,
            )
        if node_type == "Identifier":
            name = value.get("name")
            identifier_binding = (
                self._lookup_binding(name, local_scope) if isinstance(name, str) else None
            )
            if name == "undefined" and identifier_binding is None:
                return self._static_atob_cfg_semantic_value(
                    _STATIC_ATOB_CFG_UNDEFINED,
                    local_scope,
                    frame,
                    resolving=resolving,
                    depth=depth + 1,
                    budget=budget,
                )
        if node_type == "SequenceExpression":
            expressions = value.get("expressions")
            return (
                self._static_atob_cfg_semantic_value(
                    expressions[-1],
                    local_scope,
                    frame,
                    resolving=resolving,
                    depth=depth + 1,
                    budget=budget,
                )
                if isinstance(expressions, list) and expressions
                else self._static_atob_cfg_semantic_value(
                    _STATIC_ATOB_CFG_UNDEFINED,
                    local_scope,
                    frame,
                    resolving=resolving,
                    depth=depth + 1,
                    budget=budget,
                )
            )
        if node_type == "AssignmentExpression" and value.get("operator") == "=":
            return self._static_atob_cfg_semantic_value(
                value.get("right"),
                local_scope,
                frame,
                resolving=resolving,
                depth=depth + 1,
                budget=budget,
            )
        if node_type == "ConditionalExpression":
            truthiness = self._static_truthiness(value.get("test"), local_scope)
            if truthiness is not None:
                return self._static_atob_cfg_semantic_value(
                    value.get("consequent") if truthiness else value.get("alternate"),
                    local_scope,
                    frame,
                    resolving=resolving,
                    depth=depth + 1,
                    budget=budget,
                )
            left = self._static_atob_cfg_semantic_value(
                value.get("consequent"),
                local_scope,
                frame,
                resolving=resolving,
                depth=depth + 1,
                budget=budget,
            )
            right = self._static_atob_cfg_semantic_value(
                value.get("alternate"),
                local_scope,
                frame,
                resolving=resolving,
                depth=depth + 1,
                budget=budget,
            )
            if left == right:
                return left
            return self._static_atob_cfg_unknown_semantic(
                binding_state=self._join_static_atob_binding_states(
                    self._static_atob_cfg_semantic_state(left),
                    self._static_atob_cfg_semantic_state(right),
                )
            )
        if node_type == "ArrayExpression":
            elements = value.get("elements")
            if not isinstance(elements, list):
                return self._static_atob_cfg_unknown_semantic()
            projected: list[_StaticAtobCfgSemantic] = []
            complete = True
            for element in elements:
                if isinstance(element, dict) and element.get("type") == "SpreadElement":
                    spread = self._static_atob_cfg_semantic_value(
                        element.get("argument"),
                        local_scope,
                        frame,
                        resolving=resolving,
                        depth=depth + 1,
                        budget=budget,
                    )
                    if spread.kind == "array" and spread.complete:
                        projected.extend(spread.elements)
                    else:
                        complete = False
                    continue
                projected.append(
                    self._static_atob_cfg_semantic_value(
                        element if isinstance(element, dict) else _STATIC_ATOB_CFG_UNDEFINED,
                        local_scope,
                        frame,
                        resolving=resolving,
                        depth=depth + 1,
                        budget=budget,
                    )
                )
            return _StaticAtobCfgSemantic(
                "normal",
                "array",
                self._noncallable_static_atob_binding_state(
                    truthiness=True,
                    nullishness=False,
                ),
                tuple(projected),
                complete=complete,
            )
        if node_type == "ObjectExpression":
            properties = value.get("properties")
            if not isinstance(properties, list):
                return self._static_atob_cfg_unknown_semantic()
            projected_properties: list[tuple[str, _StaticAtobCfgSemantic, bool]] = []
            complete = True
            for prop in properties:
                if not isinstance(prop, dict):
                    complete = False
                    continue
                if prop.get("type") == "SpreadElement":
                    spread = self._static_atob_cfg_semantic_value(
                        prop.get("argument"),
                        local_scope,
                        frame,
                        resolving=resolving,
                        depth=depth + 1,
                        budget=budget,
                    )
                    if spread.kind == "object" and spread.complete:
                        projected_properties.extend(spread.properties)
                    else:
                        complete = False
                    continue
                property_name = _static_property_name(prop)
                if property_name is None:
                    complete = False
                    continue
                property_kind = prop.get("kind")
                getter = property_kind == "get"
                setter = property_kind == "set"
                projected_properties.append(
                    (
                        property_name,
                        (
                            self._static_atob_cfg_unknown_semantic()
                            if getter
                            else self._static_atob_cfg_semantic_value(
                                _STATIC_ATOB_CFG_UNDEFINED,
                                local_scope,
                                frame,
                                resolving=resolving,
                                depth=depth + 1,
                                budget=budget,
                            )
                            if setter
                            else self._static_atob_cfg_semantic_value(
                                prop.get("value"),
                                local_scope,
                                frame,
                                resolving=resolving,
                                depth=depth + 1,
                                budget=budget,
                            )
                        ),
                        getter,
                    )
                )
            return _StaticAtobCfgSemantic(
                "normal",
                "object",
                self._noncallable_static_atob_binding_state(
                    truthiness=True,
                    nullishness=False,
                ),
                properties=tuple(projected_properties),
                complete=complete,
            )

        state = self._static_atob_cfg_state_from_value(
            value,
            local_scope,
            frame,
            resolving=resolving,
        )
        return _StaticAtobCfgSemantic(
            "normal",
            "non_null" if state.nullishness is False else "unknown",
            state,
            complete=state.nullishness is False,
        )

    def _static_atob_cfg_initial_paths(
        self,
        binding: _Binding,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
    ) -> list[_StaticAtobCfgPath]:
        init = binding.init
        if not isinstance(init, dict):
            return [
                _StaticAtobCfgPath(
                    self._noncallable_static_atob_binding_state(
                        truthiness=False,
                        nullishness=True,
                    )
                )
            ]
        if init.get("type") != "ConditionalExpression":
            return [
                _StaticAtobCfgPath(
                    self._static_atob_cfg_state_from_value(
                        init,
                        binding.scope,
                        frame,
                        resolving=resolving,
                    )
                )
            ]
        seed = [
            _StaticAtobCfgPath(
                _StaticAtobBindingState(
                    "ambiguous",
                    bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
                    may_be_native=True,
                )
            )
        ]
        truthy, falsy = self._static_atob_cfg_branch(
            seed,
            init.get("test"),
            binding.scope,
        )
        projected: list[_StaticAtobCfgPath] = []
        for branch_paths, value in (
            (truthy, init.get("consequent")),
            (falsy, init.get("alternate")),
        ):
            state = self._static_atob_cfg_state_from_value(
                value,
                binding.scope,
                frame,
                resolving=resolving,
            )
            projected.extend(
                _StaticAtobCfgPath(state, path.conditions, path.semantic) for path in branch_paths
            )
        return self._static_atob_cfg_deduplicate(projected)

    def _static_atob_cfg_expression_definitely_no_throw(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int = 0,
    ) -> bool:
        if node is None:
            return True
        if not isinstance(node, dict) or depth > _MAX_STATIC_RESOLVE_DEPTH:
            return False
        node_type = node.get("type")
        if node_type in {
            "ArrowFunctionExpression",
            "FunctionExpression",
            "Literal",
        }:
            return True
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._static_atob_cfg_expression_definitely_no_throw(
                node.get("expression"),
                scope,
                depth=depth + 1,
            )
        if node_type == "TemplateLiteral":
            return all(
                self._static_atob_cfg_expression_definitely_no_throw(
                    expression,
                    scope,
                    depth=depth + 1,
                )
                for expression in node.get("expressions") or []
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return bool(
                isinstance(expressions, list)
                and expressions
                and all(
                    self._static_atob_cfg_expression_definitely_no_throw(
                        expression,
                        scope,
                        depth=depth + 1,
                    )
                    for expression in expressions
                )
            )
        if node_type == "UnaryExpression" and node.get("operator") in {"!", "void"}:
            return self._static_atob_cfg_expression_definitely_no_throw(
                node.get("argument"),
                scope,
                depth=depth + 1,
            )
        return False

    def _static_atob_cfg_callable_frame_completion_kind(
        self,
        frame: _AtobInvocationFrame,
    ) -> Literal["none", "possible", "definite"]:
        execution_scope = frame.execution_scope
        if self._function_scope_call_mode(execution_scope) != "sync":
            return "none"
        if self._callable_frame_definitely_abrupt(frame):
            return "definite"
        function_node = self.function_scope_nodes.get(id(execution_scope))
        if not isinstance(function_node, dict):
            return "possible"
        body = function_node.get("body")
        if (
            function_node.get("type") == "ArrowFunctionExpression"
            and isinstance(body, dict)
            and body.get("type") != "BlockStatement"
        ):
            return (
                "none"
                if self._static_atob_cfg_expression_definitely_no_throw(
                    body,
                    execution_scope,
                )
                else "possible"
            )
        if not isinstance(body, dict) or body.get("type") != "BlockStatement":
            return "possible"
        statements = body.get("body")
        if not isinstance(statements, list) or len(statements) > _MAX_STATIC_RESOLVE_NODES:
            return "possible"
        for statement in statements:
            if not isinstance(statement, dict):
                return "possible"
            statement_type = statement.get("type")
            if statement_type in {"EmptyStatement", "FunctionDeclaration"}:
                continue
            if statement_type == "ThrowStatement":
                return "definite"
            if statement_type == "ReturnStatement":
                return (
                    "none"
                    if self._static_atob_cfg_expression_definitely_no_throw(
                        statement.get("argument"),
                        execution_scope,
                    )
                    else "possible"
                )
            if statement_type == "ExpressionStatement" and (
                self._static_atob_cfg_expression_definitely_no_throw(
                    statement.get("expression"),
                    execution_scope,
                )
            ):
                continue
            return "possible"
        return "none"

    def _static_atob_cfg_resolved_call_completion_kind(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> Literal["none", "possible", "definite"]:
        invocation = self._resolve_callable_invocation(node, scope, frame)
        if invocation is not None:
            execution_scope = invocation[0].execution_scope
            if execution_scope is not None:
                if self._function_scope_call_mode(execution_scope) != "sync":
                    return "none"
                child_frame = self._matching_call_frame(node, frame)
                if child_frame is not None:
                    return self._static_atob_cfg_callable_frame_completion_kind(child_frame)
        primitive = self._static_atob_exact_primitive(node.get("callee"), scope)
        if primitive is None:
            return "possible"
        if node.get("optional") and self._static_atob_primitive_nullishness(primitive):
            return "none"
        return "definite"

    def _static_atob_cfg_expression_throw_kind(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> Literal["none", "possible", "definite"]:
        if not isinstance(node, dict):
            return "none"
        if self._runtime_expression_always_throws_receiver(
            node,
            scope,
            frame,
            depth=0,
        ):
            return "definite"
        node_type = node.get("type")
        if node_type == "Identifier":
            name = node.get("name")
            binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
            if (
                binding is None
                and isinstance(name, str)
                and name not in _STATIC_ATOB_CFG_AMBIENT_IDENTIFIERS
            ):
                return "definite"
            return "none"
        if node_type == "SequenceExpression":
            result: Literal["none", "possible", "definite"] = "none"
            for expression in node.get("expressions", []) or []:
                child = self._static_atob_cfg_expression_throw_kind(
                    expression,
                    scope,
                    frame,
                )
                if child == "definite":
                    return "definite"
                if child == "possible":
                    result = "possible"
            return result
        if node_type == "MemberExpression":
            receiver = self._static_atob_exact_primitive(node.get("object"), scope)
            return (
                "definite"
                if not node.get("optional")
                and receiver is not None
                and self._static_atob_primitive_nullishness(receiver)
                else "none"
            )
        if node_type == "CallExpression":
            callee = node.get("callee")
            if (
                isinstance(callee, dict)
                and callee.get("type") == "MemberExpression"
                and self._resolved_member_name(callee, scope) == "bind"
            ):
                return "none"
            return self._static_atob_cfg_resolved_call_completion_kind(
                node,
                scope,
                frame,
            )
        if node_type == "NewExpression":
            callee = node.get("callee")
            if (
                isinstance(callee, dict)
                and callee.get("type") == "Identifier"
                and callee.get("name") == "Error"
                and self._lookup_binding("Error", scope) is None
            ):
                return "none"
            target = self._resolve_callable_target(
                callee,
                scope,
                frame,
                depth=0,
                budget=[0],
                resolving=set(),
            )
            if target is not None:
                if not target.constructable:
                    return "definite"
                if target.execution_scope is not None:
                    child_frame = self._matching_call_frame(node, frame)
                    if child_frame is not None:
                        return self._static_atob_cfg_callable_frame_completion_kind(child_frame)
            if self._static_atob_exact_primitive(callee, scope) is not None:
                return "definite"
            return "possible"
        if node_type == "TaggedTemplateExpression":
            return (
                "definite"
                if self._static_atob_exact_primitive(node.get("tag"), scope) is not None
                else "possible"
            )
        return "none"

    def _static_atob_cfg_charge(
        self,
        node: dict[str, Any],
        charged: set[int],
    ) -> bool:
        key = id(node)
        if key in charged:
            return True
        charged.add(key)
        return self._consume_atob_binding_state_work()

    def _static_atob_cfg_apply_expression_completion(
        self,
        node: dict[str, Any],
        paths: list[_StaticAtobCfgPath],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
    ) -> list[_StaticAtobCfgPath]:
        value = self._static_atob_cfg_semantic_value(
            node,
            scope,
            frame,
            resolving=resolving,
        )
        throw_kind = self._static_atob_cfg_expression_throw_kind(
            node,
            scope,
            frame,
        )
        completed = [path for path in paths if path.completion != "normal"]
        normal = [path for path in paths if path.completion == "normal"]
        projected = [_StaticAtobCfgPath(path.state, path.conditions, value) for path in normal]
        if throw_kind == "none":
            return self._static_atob_cfg_deduplicate([*completed, *projected])
        thrown = self._static_atob_cfg_unknown_semantic(completion="throw")
        result = [
            *completed,
            *(_StaticAtobCfgPath(path.state, path.conditions, thrown) for path in normal),
        ]
        if throw_kind == "possible":
            result.extend(projected)
        return self._static_atob_cfg_deduplicate(result)

    @staticmethod
    def _static_atob_cfg_ordered_expression_children(
        node: dict[str, Any],
    ) -> tuple[Any, ...]:
        node_type = node.get("type")
        if node_type in {"CallExpression", "NewExpression"}:
            return (node.get("callee"), *(node.get("arguments") or []))
        if node_type == "SequenceExpression":
            return tuple(node.get("expressions") or [])
        if node_type == "ArrayExpression":
            return tuple(node.get("elements") or [])
        if node_type == "ObjectExpression":
            return tuple(node.get("properties") or [])
        if node_type == "Property":
            return (
                *((node.get("key"),) if node.get("computed") else ()),
                node.get("value"),
            )
        if node_type == "MemberExpression":
            return (
                node.get("object"),
                *((node.get("property"),) if node.get("computed") else ()),
            )
        if node_type in {"BinaryExpression", "AssignmentPattern"}:
            return (node.get("left"), node.get("right"))
        if node_type == "TemplateLiteral":
            return tuple(node.get("expressions") or [])
        if node_type == "TaggedTemplateExpression":
            return (node.get("tag"), node.get("quasi"))
        wrapper_key = {
            "AwaitExpression": "argument",
            "ChainExpression": "expression",
            "ParenthesizedExpression": "expression",
            "SpreadElement": "argument",
            "TSAsExpression": "expression",
            "TSNonNullExpression": "expression",
            "TSTypeAssertion": "expression",
            "TypeCastExpression": "expression",
            "UnaryExpression": "argument",
            "YieldExpression": "argument",
        }.get(str(node_type))
        return (node.get(wrapper_key),) if wrapper_key is not None else ()

    def _static_atob_cfg_execute_ordered_expressions(
        self,
        nodes: tuple[Any, ...] | list[Any],
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        result = paths
        for child in nodes:
            result = self._static_atob_cfg_execute_expression(
                child,
                result,
                binding,
                scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        return result

    def _static_atob_cfg_execute_assignment_reference(
        self,
        target: Any,
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        if not isinstance(target, dict):
            return paths
        if target.get("type") != "MemberExpression":
            return paths
        return self._static_atob_cfg_execute_expression(
            target,
            paths,
            binding,
            scope,
            frame,
            resolving=resolving,
            charged=charged,
        )

    def _static_atob_cfg_execute_variable_declarator(
        self,
        node: dict[str, Any],
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        initializer = node.get("init")
        evaluated = self._static_atob_cfg_execute_expression(
            initializer,
            paths,
            binding,
            scope,
            frame,
            resolving=resolving,
            charged=charged,
        )
        completed = [path for path in evaluated if path.completion != "normal"]
        normal = [path for path in evaluated if path.completion == "normal"]
        result = list(completed)
        for path in normal:
            result.extend(
                self._static_atob_cfg_commit_target(
                    path,
                    node.get("id"),
                    path.semantic,
                    binding,
                    scope,
                    frame,
                    node,
                    resolving=resolving,
                    charged=charged,
                )
            )
        return self._static_atob_cfg_deduplicate(result)

    def _static_atob_cfg_execute_variable_declaration(
        self,
        node: dict[str, Any],
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        declarations = node.get("declarations")
        if not isinstance(declarations, list):
            return paths
        result = paths
        for declarator in declarations:
            if not isinstance(declarator, dict):
                continue
            result = self._static_atob_cfg_execute_variable_declarator(
                declarator,
                result,
                binding,
                scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        return result

    def _static_atob_cfg_throw_path(
        self,
        path: _StaticAtobCfgPath,
        value: _StaticAtobCfgSemantic | None = None,
    ) -> _StaticAtobCfgPath:
        semantic = value if value is not None else self._static_atob_cfg_unknown_semantic()
        return _StaticAtobCfgPath(
            path.state,
            path.conditions,
            self._static_atob_cfg_with_completion(semantic, "throw"),
        )

    def _static_atob_cfg_object_property(
        self,
        source: _StaticAtobCfgSemantic,
        property_name: str | None,
    ) -> tuple[_StaticAtobCfgSemantic, bool]:
        if source.kind == "unknown":
            return self._static_atob_cfg_unknown_semantic(), True
        if source.kind == "object":
            if property_name is not None:
                for name, value, may_throw in reversed(source.properties):
                    if name == property_name:
                        return value, may_throw
            if source.complete:
                return (
                    self._static_atob_cfg_semantic_value(
                        _STATIC_ATOB_CFG_UNDEFINED,
                        self.root_scope,
                        None,
                        resolving=set(),
                    ),
                    False,
                )
            return self._static_atob_cfg_unknown_semantic(), True
        if source.kind == "non_null" and source.complete:
            return (
                self._static_atob_cfg_semantic_value(
                    _STATIC_ATOB_CFG_UNDEFINED,
                    self.root_scope,
                    None,
                    resolving=set(),
                ),
                False,
            )
        if source.kind in {"array", "non_null"}:
            return self._static_atob_cfg_unknown_semantic(), False
        return self._static_atob_cfg_unknown_semantic(), True

    def _static_atob_cfg_execute_pattern(
        self,
        pattern: Any,
        value: _StaticAtobCfgSemantic,
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        write_node: dict[str, Any],
        *,
        resolving: set[int],
        charged: set[int],
        forced_state: _StaticAtobBindingState | None = None,
    ) -> list[_StaticAtobCfgPath]:
        if not isinstance(pattern, dict) or not paths:
            return paths
        local_scope = self.node_scopes.get(id(pattern), scope)
        pattern_type = pattern.get("type")
        if pattern_type == "Identifier":
            name = pattern.get("name")
            target = self._lookup_binding(name, local_scope) if isinstance(name, str) else None
            if target is not binding:
                return paths
            if not self._static_atob_cfg_charge(write_node, charged):
                return []
            identifier_results: list[_StaticAtobCfgPath] = []
            for path in paths:
                if path.completion != "normal":
                    identifier_results.append(path)
                elif binding.kind == "const":
                    identifier_results.append(self._static_atob_cfg_throw_path(path))
                else:
                    identifier_results.append(
                        _StaticAtobCfgPath(
                            forced_state
                            if forced_state is not None
                            else self._static_atob_cfg_semantic_state(value),
                            path.conditions,
                            path.semantic,
                        )
                    )
            return self._static_atob_cfg_deduplicate(identifier_results)
        if pattern_type == "MemberExpression":
            evaluated = self._static_atob_cfg_execute_assignment_reference(
                pattern,
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            return self._static_atob_cfg_deduplicate(
                [
                    (
                        _StaticAtobCfgPath(path.state, path.conditions, value)
                        if path.completion == "normal"
                        else path
                    )
                    for path in evaluated
                ]
            )
        if pattern_type == "RestElement":
            return self._static_atob_cfg_execute_pattern(
                pattern.get("argument"),
                value,
                paths,
                binding,
                local_scope,
                frame,
                write_node,
                resolving=resolving,
                charged=charged,
                forced_state=forced_state,
            )
        if pattern_type == "AssignmentPattern":
            direct_inputs: list[_StaticAtobCfgPath] = []
            default_inputs: list[_StaticAtobCfgPath] = []
            if value.kind == "undefined":
                default_inputs = paths
            elif value.kind == "unknown":
                direct_inputs = paths
                default_inputs = paths
            else:
                direct_inputs = paths
            pattern_results = self._static_atob_cfg_execute_pattern(
                pattern.get("left"),
                value,
                direct_inputs,
                binding,
                local_scope,
                frame,
                write_node,
                resolving=resolving,
                charged=charged,
                forced_state=forced_state,
            )
            evaluated_default = self._static_atob_cfg_execute_expression(
                pattern.get("right"),
                default_inputs,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            pattern_results.extend(
                path for path in evaluated_default if path.completion != "normal"
            )
            for default_path in evaluated_default:
                if default_path.completion != "normal":
                    continue
                pattern_results.extend(
                    self._static_atob_cfg_execute_pattern(
                        pattern.get("left"),
                        default_path.semantic,
                        [default_path],
                        binding,
                        local_scope,
                        frame,
                        write_node,
                        resolving=resolving,
                        charged=charged,
                        forced_state=forced_state,
                    )
                )
            return self._static_atob_cfg_deduplicate(pattern_results)
        if pattern_type == "ArrayPattern":
            elements = pattern.get("elements")
            if not isinstance(elements, list):
                return paths
            if value.kind in {"null", "undefined"}:
                return [self._static_atob_cfg_throw_path(path) for path in paths]

            array_results: list[_StaticAtobCfgPath] = []
            active = paths
            iterator_may_throw = value.kind != "array" or not value.complete
            if iterator_may_throw:
                array_results.extend(self._static_atob_cfg_throw_path(path) for path in active)
            for index, element in enumerate(elements):
                if not active:
                    break
                if iterator_may_throw:
                    array_results.extend(self._static_atob_cfg_throw_path(path) for path in active)
                if not isinstance(element, dict):
                    continue
                if element.get("type") == "RestElement":
                    selected = (
                        _StaticAtobCfgSemantic(
                            "normal",
                            "array",
                            self._noncallable_static_atob_binding_state(
                                truthiness=True,
                                nullishness=False,
                            ),
                            value.elements[index:] if value.kind == "array" else (),
                            complete=value.kind == "array" and value.complete,
                        )
                        if value.kind == "array"
                        else _StaticAtobCfgSemantic(
                            "normal",
                            "array",
                            self._noncallable_static_atob_binding_state(
                                truthiness=True,
                                nullishness=False,
                            ),
                            complete=False,
                        )
                    )
                elif value.kind == "array":
                    selected = (
                        value.elements[index]
                        if index < len(value.elements)
                        else (
                            self._static_atob_cfg_semantic_value(
                                _STATIC_ATOB_CFG_UNDEFINED,
                                local_scope,
                                frame,
                                resolving=resolving,
                            )
                            if value.complete
                            else self._static_atob_cfg_unknown_semantic()
                        )
                    )
                else:
                    selected = self._static_atob_cfg_unknown_semantic()
                active = self._static_atob_cfg_execute_pattern(
                    element,
                    selected,
                    active,
                    binding,
                    local_scope,
                    frame,
                    write_node,
                    resolving=resolving,
                    charged=charged,
                    forced_state=forced_state,
                )
                array_results.extend(path for path in active if path.completion != "normal")
                active = [path for path in active if path.completion == "normal"]
                if element.get("type") == "RestElement":
                    break
            return self._static_atob_cfg_deduplicate([*array_results, *active])
        if pattern_type == "ObjectPattern":
            properties = pattern.get("properties")
            if not isinstance(properties, list):
                return paths
            if value.kind in {"null", "undefined"}:
                return [self._static_atob_cfg_throw_path(path) for path in paths]

            object_results: list[_StaticAtobCfgPath] = []
            active = paths
            if value.kind == "unknown":
                object_results.extend(self._static_atob_cfg_throw_path(path) for path in active)
            excluded: set[str] = set()
            exclusion_complete = True
            for prop in properties:
                if not active or not isinstance(prop, dict):
                    continue
                if prop.get("type") == "RestElement":
                    if value.kind == "object":
                        rest_properties = tuple(
                            item for item in value.properties if item[0] not in excluded
                        )
                        rest = _StaticAtobCfgSemantic(
                            "normal",
                            "object",
                            self._noncallable_static_atob_binding_state(
                                truthiness=True,
                                nullishness=False,
                            ),
                            properties=rest_properties,
                            complete=value.complete and exclusion_complete,
                        )
                        if any(item[2] for item in rest_properties) or not rest.complete:
                            object_results.extend(
                                self._static_atob_cfg_throw_path(path) for path in active
                            )
                    else:
                        rest = _StaticAtobCfgSemantic(
                            "normal",
                            "object",
                            self._noncallable_static_atob_binding_state(
                                truthiness=True,
                                nullishness=False,
                            ),
                            complete=False,
                        )
                        object_results.extend(
                            self._static_atob_cfg_throw_path(path) for path in active
                        )
                    active = self._static_atob_cfg_execute_pattern(
                        prop.get("argument"),
                        rest,
                        active,
                        binding,
                        local_scope,
                        frame,
                        write_node,
                        resolving=resolving,
                        charged=charged,
                        forced_state=forced_state,
                    )
                    object_results.extend(path for path in active if path.completion != "normal")
                    active = [path for path in active if path.completion == "normal"]
                    continue

                if prop.get("computed"):
                    evaluated_keys = self._static_atob_cfg_execute_expression(
                        prop.get("key"),
                        active,
                        binding,
                        local_scope,
                        frame,
                        resolving=resolving,
                        charged=charged,
                    )
                    object_results.extend(
                        path for path in evaluated_keys if path.completion != "normal"
                    )
                    active = [path for path in evaluated_keys if path.completion == "normal"]
                property_name = _static_property_name(prop)
                if property_name is None:
                    exclusion_complete = False
                else:
                    excluded.add(property_name)
                selected, getter_may_throw = self._static_atob_cfg_object_property(
                    value,
                    property_name,
                )
                if getter_may_throw:
                    object_results.extend(self._static_atob_cfg_throw_path(path) for path in active)
                active = self._static_atob_cfg_execute_pattern(
                    prop.get("value"),
                    selected,
                    active,
                    binding,
                    local_scope,
                    frame,
                    write_node,
                    resolving=resolving,
                    charged=charged,
                    forced_state=forced_state,
                )
                object_results.extend(path for path in active if path.completion != "normal")
                active = [path for path in active if path.completion == "normal"]
            return self._static_atob_cfg_deduplicate([*object_results, *active])
        return paths

    def _static_atob_cfg_commit_target(
        self,
        path: _StaticAtobCfgPath,
        target: Any,
        value: Any,
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        write_node: dict[str, Any],
        *,
        resolving: set[int],
        charged: set[int],
        forced_state: _StaticAtobBindingState | None = None,
    ) -> list[_StaticAtobCfgPath]:
        semantic = self._static_atob_cfg_semantic_value(
            value,
            scope,
            frame,
            resolving=resolving,
        )
        return self._static_atob_cfg_execute_pattern(
            target,
            semantic,
            [path],
            binding,
            scope,
            frame,
            write_node,
            resolving=resolving,
            charged=charged,
            forced_state=forced_state,
        )

    def _static_atob_cfg_execute_assignment(
        self,
        node: dict[str, Any],
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
        value_override: Any = _STATIC_ATOB_CFG_UNKNOWN,
    ) -> list[_StaticAtobCfgPath]:
        target = node.get("left")
        right = node.get("right")
        operator = node.get("operator")
        evaluated_target = self._static_atob_cfg_execute_assignment_reference(
            target,
            paths,
            binding,
            scope,
            frame,
            resolving=resolving,
            charged=charged,
        )
        override_semantic = (
            None
            if value_override is _STATIC_ATOB_CFG_UNKNOWN
            else self._static_atob_cfg_semantic_value(
                value_override,
                scope,
                frame,
                resolving=resolving,
            )
        )
        if operator in {"&&=", "||=", "??="}:
            result = [path for path in evaluated_target if path.completion != "normal"]
            assignment_inputs: list[_StaticAtobCfgPath] = []
            for path in evaluated_target:
                if path.completion != "normal":
                    continue
                decision = (
                    path.state.truthiness
                    if operator == "&&="
                    else (None if path.state.truthiness is None else not path.state.truthiness)
                    if operator == "||="
                    else path.state.nullishness
                )
                if decision is not True:
                    result.append(path)
                if decision is not False:
                    assignment_inputs.append(path)
            if value_override is _STATIC_ATOB_CFG_UNKNOWN:
                assignment_inputs = self._static_atob_cfg_execute_expression(
                    right,
                    assignment_inputs,
                    binding,
                    scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
            result.extend(path for path in assignment_inputs if path.completion != "normal")
            for path in assignment_inputs:
                if path.completion != "normal":
                    continue
                result.extend(
                    self._static_atob_cfg_commit_target(
                        path,
                        target,
                        path.semantic if override_semantic is None else override_semantic,
                        binding,
                        scope,
                        frame,
                        node,
                        resolving=resolving,
                        charged=charged,
                    )
                )
            return self._static_atob_cfg_deduplicate(result)

        evaluated = (
            evaluated_target
            if value_override is not _STATIC_ATOB_CFG_UNKNOWN
            else self._static_atob_cfg_execute_expression(
                right,
                evaluated_target,
                binding,
                scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        )
        normal_paths = [path for path in evaluated if path.completion == "normal"]
        result = [path for path in evaluated if path.completion != "normal"]
        if not normal_paths:
            return self._static_atob_cfg_deduplicate(result)

        if operator != "=":
            target_name = target.get("name") if isinstance(target, dict) else None
            target_scope = (
                self.node_scopes.get(id(target), scope) if isinstance(target, dict) else scope
            )
            target_is_binding = bool(
                isinstance(target, dict)
                and target.get("type") == "Identifier"
                and isinstance(target_name, str)
                and self._lookup_binding(target_name, target_scope) is binding
            )
            for path in normal_paths:
                right_state = self._static_atob_cfg_semantic_state(
                    path.semantic if override_semantic is None else override_semantic
                )
                primitive = (
                    self._static_atob_compound_primitive(
                        path.state.primitive,
                        right_state.primitive,
                        operator,
                    )
                    if target_is_binding
                    else None
                )
                noncallable = (
                    self._static_atob_primitive_state(primitive)
                    if primitive is not None
                    else self._noncallable_static_atob_binding_state(
                        truthiness=None,
                        nullishness=False,
                    )
                )
                assignment_path = _StaticAtobCfgPath(
                    path.state,
                    path.conditions,
                    self._static_atob_cfg_semantic_from_state(noncallable),
                )
                result.extend(
                    self._static_atob_cfg_commit_target(
                        assignment_path,
                        target,
                        assignment_path.semantic,
                        binding,
                        scope,
                        frame,
                        node,
                        resolving=resolving,
                        charged=charged,
                        forced_state=noncallable,
                    )
                )
            return self._static_atob_cfg_deduplicate(result)

        for path in normal_paths:
            self_assignment = bool(
                isinstance(target, dict)
                and target.get("type") == "Identifier"
                and isinstance(right, dict)
                and right.get("type") == "Identifier"
                and target.get("name") == right.get("name")
            )
            result.extend(
                self._static_atob_cfg_commit_target(
                    path,
                    target,
                    path.semantic if override_semantic is None else override_semantic,
                    binding,
                    scope,
                    frame,
                    node,
                    resolving=resolving,
                    charged=charged,
                    forced_state=path.state if self_assignment else None,
                )
            )
        return self._static_atob_cfg_deduplicate(result)

    def _static_atob_cfg_execute_expression(
        self,
        node: Any,
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        if not isinstance(node, dict) or not paths:
            return paths
        local_scope = self.node_scopes.get(id(node), scope)
        node_type = node.get("type")
        if node_type == "AssignmentExpression":
            return self._static_atob_cfg_execute_assignment(
                node,
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        if node_type == "UpdateExpression":
            target = node.get("argument")
            target_name = target.get("name") if isinstance(target, dict) else None
            target_scope = (
                self.node_scopes.get(id(target), local_scope)
                if isinstance(target, dict)
                else local_scope
            )
            target_is_binding = bool(
                isinstance(target, dict)
                and target.get("type") == "Identifier"
                and isinstance(target_name, str)
                and self._lookup_binding(target_name, target_scope) is binding
            )
            evaluated = self._static_atob_cfg_execute_assignment_reference(
                target,
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            result = [path for path in evaluated if path.completion != "normal"]
            for path in evaluated:
                if path.completion != "normal":
                    continue
                primitive = (
                    self._static_atob_updated_primitive(
                        path.state.primitive,
                        node.get("operator"),
                    )
                    if target_is_binding
                    else None
                )
                noncallable = (
                    self._static_atob_primitive_state(primitive)
                    if primitive is not None
                    else self._noncallable_static_atob_binding_state(
                        truthiness=None,
                        nullishness=False,
                    )
                )
                expression_state = (
                    noncallable
                    if node.get("prefix")
                    else (
                        self._static_atob_primitive_state(path.state.primitive)
                        if target_is_binding and path.state.primitive is not None
                        else self._noncallable_static_atob_binding_state(
                            truthiness=None,
                            nullishness=False,
                        )
                    )
                )
                update_path = _StaticAtobCfgPath(
                    path.state,
                    path.conditions,
                    self._static_atob_cfg_semantic_from_state(expression_state),
                )
                result.extend(
                    self._static_atob_cfg_commit_target(
                        update_path,
                        target,
                        update_path.semantic,
                        binding,
                        local_scope,
                        frame,
                        node,
                        resolving=resolving,
                        charged=charged,
                        forced_state=noncallable,
                    )
                )
            return self._static_atob_cfg_deduplicate(result)
        if node_type == "SequenceExpression":
            result = paths
            for expression in node.get("expressions", []) or []:
                result = self._static_atob_cfg_execute_expression(
                    expression,
                    result,
                    binding,
                    local_scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
            return result
        if node_type == "ConditionalExpression":
            tested = self._static_atob_cfg_execute_expression(
                node.get("test"),
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            completed = [path for path in tested if path.completion != "normal"]
            normal = [path for path in tested if path.completion == "normal"]
            truthy, falsy = self._static_atob_cfg_branch(
                normal,
                node.get("test"),
                local_scope,
            )
            return self._static_atob_cfg_deduplicate(
                [
                    *completed,
                    *self._static_atob_cfg_execute_expression(
                        node.get("consequent"),
                        truthy,
                        binding,
                        local_scope,
                        frame,
                        resolving=resolving,
                        charged=charged,
                    ),
                    *self._static_atob_cfg_execute_expression(
                        node.get("alternate"),
                        falsy,
                        binding,
                        local_scope,
                        frame,
                        resolving=resolving,
                        charged=charged,
                    ),
                ]
            )
        if node_type == "LogicalExpression":
            left_paths = self._static_atob_cfg_execute_expression(
                node.get("left"),
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            completed = [path for path in left_paths if path.completion != "normal"]
            normal = [path for path in left_paths if path.completion == "normal"]
            operator = node.get("operator")
            left = node.get("left")
            if operator == "??":
                nullishness = self._static_nullishness(left, local_scope)
                if nullishness is False:
                    return left_paths
                if nullishness is True:
                    return self._static_atob_cfg_deduplicate(
                        [
                            *completed,
                            *self._static_atob_cfg_execute_expression(
                                node.get("right"),
                                normal,
                                binding,
                                local_scope,
                                frame,
                                resolving=resolving,
                                charged=charged,
                            ),
                        ]
                    )
                executed = self._static_atob_cfg_execute_expression(
                    node.get("right"),
                    normal,
                    binding,
                    local_scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
                return self._static_atob_cfg_deduplicate([*completed, *normal, *executed])
            truthy, falsy = self._static_atob_cfg_branch(
                normal,
                left,
                local_scope,
            )
            right_inputs = truthy if operator == "&&" else falsy
            skipped = falsy if operator == "&&" else truthy
            return self._static_atob_cfg_deduplicate(
                [
                    *completed,
                    *skipped,
                    *self._static_atob_cfg_execute_expression(
                        node.get("right"),
                        right_inputs,
                        binding,
                        local_scope,
                        frame,
                        resolving=resolving,
                        charged=charged,
                    ),
                ]
            )
        ordered_children = self._static_atob_cfg_ordered_expression_children(node)
        evaluated = (
            self._static_atob_cfg_execute_ordered_expressions(
                ordered_children,
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            if ordered_children
            else paths
        )
        return self._static_atob_cfg_apply_expression_completion(
            node,
            evaluated,
            local_scope,
            frame,
            resolving=resolving,
        )

    def _static_atob_cfg_execute_ordered_before_occurrence(
        self,
        nodes: tuple[Any, ...] | list[Any],
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        ancestor_ids: frozenset[int],
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath] | None:
        result = paths
        for child in nodes:
            if isinstance(child, dict) and id(child) in ancestor_ids:
                return self._static_atob_cfg_execute_before_occurrence(
                    child,
                    [path for path in result if path.completion == "normal"],
                    binding,
                    scope,
                    frame,
                    ancestor_ids,
                    resolving=resolving,
                    charged=charged,
                )
            result = self._static_atob_cfg_execute_expression(
                child,
                result,
                binding,
                scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        return None

    def _static_atob_cfg_execute_before_occurrence(
        self,
        node: Any,
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        ancestor_ids: frozenset[int],
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath] | None:
        if not isinstance(node, dict) or id(node) not in ancestor_ids:
            return None
        if node.get("type") == "Identifier":
            return [path for path in paths if path.completion == "normal"]
        local_scope = self.node_scopes.get(id(node), scope)
        node_type = node.get("type")
        if node_type in {"BlockStatement", "Program"}:
            statements = node.get("body")
            if not isinstance(statements, list):
                return None
            result = paths
            for statement in statements:
                if not isinstance(statement, dict):
                    continue
                if id(statement) in ancestor_ids:
                    return self._static_atob_cfg_execute_before_occurrence(
                        statement,
                        [path for path in result if path.completion == "normal"],
                        binding,
                        local_scope,
                        frame,
                        ancestor_ids,
                        resolving=resolving,
                        charged=charged,
                    )
                result = self._static_atob_cfg_execute_statement(
                    statement,
                    result,
                    binding,
                    local_scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
            return None
        if node_type == "ExpressionStatement":
            return self._static_atob_cfg_execute_before_occurrence(
                node.get("expression"),
                paths,
                binding,
                local_scope,
                frame,
                ancestor_ids,
                resolving=resolving,
                charged=charged,
            )
        if node_type == "VariableDeclaration":
            declarations = node.get("declarations")
            if not isinstance(declarations, list):
                return None
            result = paths
            for declarator in declarations:
                if not isinstance(declarator, dict):
                    continue
                if id(declarator) in ancestor_ids:
                    return self._static_atob_cfg_execute_before_occurrence(
                        declarator,
                        [path for path in result if path.completion == "normal"],
                        binding,
                        local_scope,
                        frame,
                        ancestor_ids,
                        resolving=resolving,
                        charged=charged,
                    )
                result = self._static_atob_cfg_execute_variable_declarator(
                    declarator,
                    result,
                    binding,
                    local_scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
            return None
        if node_type == "VariableDeclarator":
            initializer = node.get("init")
            if isinstance(initializer, dict) and id(initializer) in ancestor_ids:
                return self._static_atob_cfg_execute_before_occurrence(
                    initializer,
                    paths,
                    binding,
                    local_scope,
                    frame,
                    ancestor_ids,
                    resolving=resolving,
                    charged=charged,
                )
            return None
        if node_type in {"ConditionalExpression", "IfStatement"}:
            test = node.get("test")
            if isinstance(test, dict) and id(test) in ancestor_ids:
                return self._static_atob_cfg_execute_before_occurrence(
                    test,
                    paths,
                    binding,
                    local_scope,
                    frame,
                    ancestor_ids,
                    resolving=resolving,
                    charged=charged,
                )
            tested = self._static_atob_cfg_execute_expression(
                test,
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            normal = [path for path in tested if path.completion == "normal"]
            truthy, falsy = self._static_atob_cfg_branch(
                normal,
                test,
                local_scope,
            )
            consequent = node.get("consequent")
            alternate = node.get("alternate")
            if isinstance(consequent, dict) and id(consequent) in ancestor_ids:
                selected = truthy
                child = consequent
            elif isinstance(alternate, dict) and id(alternate) in ancestor_ids:
                selected = falsy
                child = alternate
            else:
                return None
            return self._static_atob_cfg_execute_before_occurrence(
                child,
                selected,
                binding,
                local_scope,
                frame,
                ancestor_ids,
                resolving=resolving,
                charged=charged,
            )
        if node_type == "LogicalExpression":
            left = node.get("left")
            right = node.get("right")
            if isinstance(left, dict) and id(left) in ancestor_ids:
                return self._static_atob_cfg_execute_before_occurrence(
                    left,
                    paths,
                    binding,
                    local_scope,
                    frame,
                    ancestor_ids,
                    resolving=resolving,
                    charged=charged,
                )
            if not isinstance(right, dict) or id(right) not in ancestor_ids:
                return None
            evaluated_left = self._static_atob_cfg_execute_expression(
                left,
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            normal = [path for path in evaluated_left if path.completion == "normal"]
            operator = node.get("operator")
            if operator == "??":
                nullishness = self._static_nullishness(left, local_scope)
                selected = normal if nullishness is True else [] if nullishness is False else normal
            else:
                truthy, falsy = self._static_atob_cfg_branch(
                    normal,
                    left,
                    local_scope,
                )
                selected = truthy if operator == "&&" else falsy
            return self._static_atob_cfg_execute_before_occurrence(
                right,
                selected,
                binding,
                local_scope,
                frame,
                ancestor_ids,
                resolving=resolving,
                charged=charged,
            )
        if node_type == "AssignmentExpression":
            target = node.get("left")
            right = node.get("right")
            if isinstance(target, dict) and id(target) in ancestor_ids:
                return self._static_atob_cfg_execute_before_occurrence(
                    target,
                    paths,
                    binding,
                    local_scope,
                    frame,
                    ancestor_ids,
                    resolving=resolving,
                    charged=charged,
                )
            if not isinstance(right, dict) or id(right) not in ancestor_ids:
                return None
            evaluated_target = self._static_atob_cfg_execute_assignment_reference(
                target,
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            return self._static_atob_cfg_execute_before_occurrence(
                right,
                [path for path in evaluated_target if path.completion == "normal"],
                binding,
                local_scope,
                frame,
                ancestor_ids,
                resolving=resolving,
                charged=charged,
            )
        if node_type in {"ReturnStatement", "ThrowStatement"}:
            return self._static_atob_cfg_execute_before_occurrence(
                node.get("argument"),
                paths,
                binding,
                local_scope,
                frame,
                ancestor_ids,
                resolving=resolving,
                charged=charged,
            )
        if node_type == "TryStatement":
            block = node.get("block")
            if isinstance(block, dict) and id(block) in ancestor_ids:
                return self._static_atob_cfg_execute_before_occurrence(
                    block,
                    paths,
                    binding,
                    local_scope,
                    frame,
                    ancestor_ids,
                    resolving=resolving,
                    charged=charged,
                )
            handler = node.get("handler")
            if isinstance(handler, dict) and id(handler) in ancestor_ids:
                attempted = self._static_atob_cfg_execute_statement(
                    block,
                    paths,
                    binding,
                    local_scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
                handler_inputs = [path for path in attempted if path.completion == "throw"]
                return self._static_atob_cfg_execute_before_occurrence(
                    handler,
                    handler_inputs,
                    binding,
                    self.node_scopes.get(id(handler), local_scope),
                    frame,
                    ancestor_ids,
                    resolving=resolving,
                    charged=charged,
                )
            return None
        if node_type == "CatchClause":
            bound = self._static_atob_cfg_bind_catch_parameter(
                node,
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            return self._static_atob_cfg_execute_before_occurrence(
                node.get("body"),
                [path for path in bound if path.completion == "normal"],
                binding,
                local_scope,
                frame,
                ancestor_ids,
                resolving=resolving,
                charged=charged,
            )
        if node_type == "LabeledStatement":
            return self._static_atob_cfg_execute_before_occurrence(
                node.get("body"),
                paths,
                binding,
                local_scope,
                frame,
                ancestor_ids,
                resolving=resolving,
                charged=charged,
            )
        ordered_children = self._static_atob_cfg_ordered_expression_children(node)
        if not ordered_children:
            return None
        return self._static_atob_cfg_execute_ordered_before_occurrence(
            ordered_children,
            paths,
            binding,
            local_scope,
            frame,
            ancestor_ids,
            resolving=resolving,
            charged=charged,
        )

    def _static_atob_cfg_execute_declaration_suffix(
        self,
        frontier: _StaticAtobCfgFrontier,
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath] | None:
        declaration = frontier.declaration_statement
        if declaration.get("type") != "VariableDeclaration":
            return None
        declarators = declaration.get("declarations")
        if not isinstance(declarators, list):
            return None
        try:
            declaration_index = next(
                index
                for index, declarator in enumerate(declarators)
                if declarator is frontier.declaration_declarator
            )
        except StopIteration:
            return None
        result = paths
        for declarator in declarators[declaration_index + 1 :]:
            if not isinstance(declarator, dict):
                continue
            if (
                frontier.declaration_index == frontier.use_index
                and id(declarator) in frontier.use_ancestor_ids
            ):
                return self._static_atob_cfg_execute_before_occurrence(
                    declarator,
                    [path for path in result if path.completion == "normal"],
                    binding,
                    scope,
                    frame,
                    frontier.use_ancestor_ids,
                    resolving=resolving,
                    charged=charged,
                )
            result = self._static_atob_cfg_execute_variable_declarator(
                declarator,
                result,
                binding,
                scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        return (
            None
            if frontier.declaration_index == frontier.use_index
            else self._static_atob_cfg_deduplicate(result)
        )

    def _static_atob_cfg_expression_is_pure(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int = 0,
    ) -> bool:
        if node is None:
            return True
        if not isinstance(node, dict) or depth > _MAX_STATIC_RESOLVE_DEPTH:
            return False
        node_type = node.get("type")
        if node_type in {
            "ArrowFunctionExpression",
            "ClassExpression",
            "FunctionExpression",
            "Literal",
            "ThisExpression",
        }:
            return True
        if node_type == "Identifier":
            name = node.get("name")
            binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
            return bool(
                name in _STATIC_ATOB_CFG_AMBIENT_IDENTIFIERS
                or binding is not None
                and (
                    binding.kind in {"function", "parameter", "var"}
                    or binding.declaration_start < self._range_start(node)
                )
            )
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._static_atob_cfg_expression_is_pure(
                node.get("expression"),
                scope,
                depth=depth + 1,
            )
        if node_type == "UnaryExpression" and node.get("operator") in {
            "!",
            "+",
            "-",
            "typeof",
            "void",
            "~",
        }:
            return self._static_atob_cfg_expression_is_pure(
                node.get("argument"),
                scope,
                depth=depth + 1,
            )
        if node_type in {"ArrayExpression", "SequenceExpression", "TemplateLiteral"}:
            key = "elements" if node_type == "ArrayExpression" else "expressions"
            return all(
                self._static_atob_cfg_expression_is_pure(
                    child,
                    scope,
                    depth=depth + 1,
                )
                for child in node.get(key) or []
            )
        return False

    def _static_atob_cfg_statement_is_noop(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int = 0,
    ) -> bool:
        if node is None:
            return True
        if not isinstance(node, dict) or depth > _MAX_STATIC_RESOLVE_DEPTH:
            return False
        local_scope = self.node_scopes.get(id(node), scope)
        node_type = node.get("type")
        if node_type in {"DebuggerStatement", "EmptyStatement"}:
            return True
        if node_type == "ExpressionStatement":
            return self._static_atob_cfg_expression_is_pure(
                node.get("expression"),
                local_scope,
                depth=depth + 1,
            )
        if node_type == "BlockStatement":
            return all(
                self._static_atob_cfg_statement_is_noop(
                    statement,
                    local_scope,
                    depth=depth + 1,
                )
                for statement in node.get("body") or []
            )
        if node_type == "IfStatement":
            return bool(
                self._static_atob_cfg_expression_is_pure(
                    node.get("test"),
                    local_scope,
                    depth=depth + 1,
                )
                and self._static_atob_cfg_statement_is_noop(
                    node.get("consequent"),
                    local_scope,
                    depth=depth + 1,
                )
                and self._static_atob_cfg_statement_is_noop(
                    node.get("alternate"),
                    local_scope,
                    depth=depth + 1,
                )
            )
        if node_type == "LabeledStatement":
            return self._static_atob_cfg_statement_is_noop(
                node.get("body"),
                local_scope,
                depth=depth + 1,
            )
        return False

    def _static_atob_cfg_completion_target(
        self,
        statement: dict[str, Any],
    ) -> _StaticAtobCfgCompletionTarget | None:
        label = statement.get("label")
        if not isinstance(label, dict):
            return None
        name = label.get("name")
        if not isinstance(name, str):
            return "unresolved"
        current: dict[str, Any] = statement
        for _ in range(_MAX_STATIC_AST_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict):
                break
            if parent.get("type") == "LabeledStatement":
                parent_label = parent.get("label")
                if isinstance(parent_label, dict) and parent_label.get("name") == name:
                    return id(parent)
            if parent.get("type") in {
                "ArrowFunctionExpression",
                "FunctionDeclaration",
                "FunctionExpression",
                "Program",
            }:
                break
            current = parent
        return "unresolved"

    def _static_atob_cfg_loop_label_targets(
        self,
        loop: dict[str, Any],
    ) -> frozenset[int]:
        targets: set[int] = set()
        current = loop
        for _ in range(_MAX_STATIC_AST_DEPTH + 1):
            parent = self.parents.get(id(current))
            if (
                not isinstance(parent, dict)
                or parent.get("type") != "LabeledStatement"
                or parent.get("body") is not current
            ):
                break
            targets.add(id(parent))
            current = parent
        return frozenset(targets)

    def _static_atob_cfg_execute_statements(
        self,
        statements: list[Any] | tuple[Any, ...],
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        result = paths
        for statement in statements:
            normal = [path for path in result if path.completion == "normal"]
            completed = [path for path in result if path.completion != "normal"]
            if not normal:
                break
            result = self._static_atob_cfg_deduplicate(
                [
                    *completed,
                    *self._static_atob_cfg_execute_statement(
                        statement,
                        normal,
                        binding,
                        scope,
                        frame,
                        resolving=resolving,
                        charged=charged,
                    ),
                ]
            )
            if not result and self.atob_trace_work_limit_hit:
                break
        return result

    def _static_atob_cfg_execute_switch(
        self,
        node: dict[str, Any],
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        cases = node.get("cases")
        if not isinstance(cases, list):
            return paths
        evaluated_discriminant = self._static_atob_cfg_execute_expression(
            node.get("discriminant"),
            paths,
            binding,
            scope,
            frame,
            resolving=resolving,
            charged=charged,
        )
        result = [path for path in evaluated_discriminant if path.completion != "normal"]
        searching = [path for path in evaluated_discriminant if path.completion == "normal"]
        discriminant = self._static_atob_cfg_primitive(
            node.get("discriminant"),
            scope,
        )
        default_index = next(
            (
                index
                for index, case in enumerate(cases)
                if isinstance(case, dict) and case.get("test") is None
            ),
            None,
        )
        entries: list[tuple[int | None, list[_StaticAtobCfgPath]]] = []
        for index, case in enumerate(cases):
            if not searching or not isinstance(case, dict):
                continue
            test = case.get("test")
            if test is None:
                continue
            tested = self._static_atob_cfg_execute_expression(
                test,
                searching,
                binding,
                scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            result.extend(path for path in tested if path.completion != "normal")
            searching = [path for path in tested if path.completion == "normal"]
            case_value = self._static_atob_cfg_primitive(test, scope)
            if (
                discriminant is not _STATIC_ATOB_CFG_UNKNOWN
                and case_value is not _STATIC_ATOB_CFG_UNKNOWN
            ):
                if case_value == discriminant:
                    entries.append((index, searching))
                    searching = []
                continue
            entries.append((index, list(searching)))
        if searching:
            entries.append((default_index, searching))

        for entry, entry_paths in entries:
            if entry is None:
                result.extend(entry_paths)
                continue
            active = entry_paths
            for case in cases[entry:]:
                if not active:
                    break
                if not isinstance(case, dict):
                    continue
                consequent = case.get("consequent")
                executed = self._static_atob_cfg_execute_statements(
                    consequent if isinstance(consequent, list) else [],
                    active,
                    binding,
                    scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
                result.extend(
                    _StaticAtobCfgPath(
                        path.state,
                        path.conditions,
                        self._static_atob_cfg_with_completion(path.semantic, "normal"),
                    )
                    for path in executed
                    if path.completion == "break" and path.completion_target is None
                )
                result.extend(
                    path
                    for path in executed
                    if path.completion != "normal"
                    and not (path.completion == "break" and path.completion_target is None)
                )
                active = [path for path in executed if path.completion == "normal"]
            result.extend(active)
        return self._static_atob_cfg_deduplicate(result)

    def _static_atob_cfg_bind_catch_parameter(
        self,
        handler: dict[str, Any],
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        parameter = handler.get("param")
        result: list[_StaticAtobCfgPath] = []
        for path in paths:
            value = path.semantic
            normalized = _StaticAtobCfgPath(
                path.state,
                path.conditions,
                self._static_atob_cfg_with_completion(value, "normal"),
            )
            if not isinstance(parameter, dict):
                result.append(normalized)
                continue
            result.extend(
                self._static_atob_cfg_execute_pattern(
                    parameter,
                    value,
                    [normalized],
                    binding,
                    scope,
                    frame,
                    handler,
                    resolving=resolving,
                    charged=charged,
                )
            )
        return self._static_atob_cfg_deduplicate(result)

    def _static_atob_cfg_execute_try(
        self,
        node: dict[str, Any],
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        block = node.get("block")
        block_body = block.get("body") if isinstance(block, dict) else None
        attempted = self._static_atob_cfg_execute_statements(
            block_body if isinstance(block_body, list) else [],
            paths,
            binding,
            scope,
            frame,
            resolving=resolving,
            charged=charged,
        )
        handler = node.get("handler")
        merged: list[_StaticAtobCfgPath] = []
        for path in attempted:
            if path.completion != "throw" or not isinstance(handler, dict):
                merged.append(path)
                continue
            handler_body = handler.get("body")
            statements = (
                handler_body.get("body")
                if isinstance(handler_body, dict) and handler_body.get("type") == "BlockStatement"
                else None
            )
            handler_scope = self.node_scopes.get(id(handler), scope)
            bound = self._static_atob_cfg_bind_catch_parameter(
                handler,
                [path],
                binding,
                handler_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            merged.extend(path for path in bound if path.completion != "normal")
            merged.extend(
                self._static_atob_cfg_execute_statements(
                    statements if isinstance(statements, list) else [],
                    [path for path in bound if path.completion == "normal"],
                    binding,
                    handler_scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
            )
        finalizer = node.get("finalizer")
        if not isinstance(finalizer, dict):
            return self._static_atob_cfg_deduplicate(merged)
        finalizer_body = finalizer.get("body")
        result: list[_StaticAtobCfgPath] = []
        for path in merged:
            prior_semantic = path.semantic
            finalized = self._static_atob_cfg_execute_statements(
                finalizer_body if isinstance(finalizer_body, list) else [],
                [
                    _StaticAtobCfgPath(
                        path.state,
                        path.conditions,
                        self._static_atob_cfg_with_completion(path.semantic, "normal"),
                    )
                ],
                binding,
                self.node_scopes.get(id(finalizer), scope),
                frame,
                resolving=resolving,
                charged=charged,
            )
            result.extend(
                _StaticAtobCfgPath(
                    finalized_path.state,
                    finalized_path.conditions,
                    (
                        prior_semantic
                        if finalized_path.completion == "normal"
                        else finalized_path.semantic
                    ),
                )
                for finalized_path in finalized
            )
        return self._static_atob_cfg_deduplicate(result)

    def _static_atob_cfg_iterable_values(
        self,
        node: Any,
        scope: _Scope,
        *,
        for_in: bool,
    ) -> list[Any] | None:
        if not isinstance(node, dict):
            return None
        node_type = node.get("type")
        if not for_in and node_type == "ArrayExpression":
            elements = node.get("elements")
            if not isinstance(elements, list) or len(elements) > _MAX_STATIC_RESOLVE_NODES:
                if isinstance(elements, list):
                    self.resolve_node_cap_hit = True
                return None
            return [
                element if isinstance(element, dict) else _STATIC_ATOB_CFG_UNDEFINED
                for element in elements
            ]
        if not for_in and node_type == "Literal" and isinstance(node.get("value"), str):
            value = node["value"]
            if len(value) > _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
                return None
            return [{"type": "Literal", "value": char} for char in value]
        if for_in and node_type == "ObjectExpression":
            properties = node.get("properties")
            if not isinstance(properties, list) or len(properties) > _MAX_STATIC_RESOLVE_NODES:
                if isinstance(properties, list):
                    self.resolve_node_cap_hit = True
                return None
            keys: list[dict[str, Any]] = []
            for prop in properties:
                if not isinstance(prop, dict) or prop.get("type") == "SpreadElement":
                    return None
                name = _static_property_name(prop)
                if name is None:
                    return None
                keys.append({"type": "Literal", "value": name})
            return keys
        return None

    def _static_atob_cfg_iteration_binding(
        self,
        loop: dict[str, Any],
        scope: _Scope,
    ) -> _Binding | None:
        target = loop.get("left")
        if isinstance(target, dict) and target.get("type") == "VariableDeclaration":
            declarations = target.get("declarations")
            if not isinstance(declarations, list) or len(declarations) != 1:
                return None
            declarator = declarations[0]
            target = declarator.get("id") if isinstance(declarator, dict) else None
        if not isinstance(target, dict) or target.get("type") != "Identifier":
            return None
        name = target.get("name")
        target_scope = self.node_scopes.get(id(target), scope)
        return self._lookup_binding(name, target_scope) if isinstance(name, str) else None

    def _static_atob_cfg_execute_iteration_body(
        self,
        loop: dict[str, Any],
        body: Any,
        value: Any,
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        iteration_binding = self._static_atob_cfg_iteration_binding(loop, scope)
        if iteration_binding is None or iteration_binding is binding:
            return self._static_atob_cfg_execute_statement(
                body,
                paths,
                binding,
                scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        semantic = self._static_atob_cfg_semantic_value(
            value,
            scope,
            frame,
            resolving=resolving,
        )
        key = id(iteration_binding)
        had_prior = key in self.static_atob_cfg_iteration_states
        prior = self.static_atob_cfg_iteration_states.get(key)
        self.static_atob_cfg_iteration_states[key] = self._static_atob_cfg_semantic_state(semantic)
        try:
            return self._static_atob_cfg_execute_statement(
                body,
                paths,
                binding,
                scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        finally:
            if had_prior and prior is not None:
                self.static_atob_cfg_iteration_states[key] = prior
            else:
                self.static_atob_cfg_iteration_states.pop(key, None)

    def _static_atob_cfg_execute_iteration(
        self,
        loop: dict[str, Any],
        body: Any,
        value: Any,
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        assignment_node = {
            "type": "AssignmentExpression",
            "operator": "=",
            "left": loop.get("left"),
            "right": None,
        }
        assigned = self._static_atob_cfg_execute_assignment(
            assignment_node,
            paths,
            binding,
            scope,
            frame,
            resolving=resolving,
            charged=charged,
            value_override=value,
        )
        if id(assignment_node) in charged:
            charged.remove(id(assignment_node))
            if not self._static_atob_cfg_charge(loop, charged):
                return []
        return self._static_atob_cfg_execute_iteration_body(
            loop,
            body,
            value,
            assigned,
            binding,
            scope,
            frame,
            resolving=resolving,
            charged=charged,
        )

    def _static_atob_cfg_partition_iteration_completions(
        self,
        paths: list[_StaticAtobCfgPath],
        label_targets: frozenset[int],
    ) -> tuple[list[_StaticAtobCfgPath], list[_StaticAtobCfgPath]]:
        exits: list[_StaticAtobCfgPath] = []
        continuations: list[_StaticAtobCfgPath] = []
        for path in paths:
            consumed_break = bool(path.completion == "break" and path.completion_target is None)
            consumed_continue = bool(
                path.completion == "continue"
                and (path.completion_target is None or path.completion_target in label_targets)
            )
            if path.completion == "normal" or consumed_continue:
                continuations.append(
                    path
                    if path.completion == "normal"
                    else _StaticAtobCfgPath(
                        path.state,
                        path.conditions,
                        self._static_atob_cfg_with_completion(
                            path.semantic,
                            "normal",
                        ),
                    )
                )
            elif consumed_break:
                exits.append(
                    _StaticAtobCfgPath(
                        path.state,
                        path.conditions,
                        self._static_atob_cfg_with_completion(
                            path.semantic,
                            "normal",
                        ),
                    )
                )
            else:
                exits.append(path)
        return (
            self._static_atob_cfg_deduplicate(exits),
            self._static_atob_cfg_deduplicate(continuations),
        )

    def _static_atob_cfg_execute_loop(
        self,
        node: dict[str, Any],
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        node_type = node.get("type")
        body = node.get("body")
        label_targets = self._static_atob_cfg_loop_label_targets(node)
        if node_type in {"ForInStatement", "ForOfStatement"}:
            evaluated_right = self._static_atob_cfg_execute_expression(
                node.get("right"),
                paths,
                binding,
                scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            completed = [path for path in evaluated_right if path.completion != "normal"]
            paths = [path for path in evaluated_right if path.completion == "normal"]
            values = self._static_atob_cfg_iterable_values(
                node.get("right"),
                scope,
                for_in=node_type == "ForInStatement",
            )
            if values is None:
                result = [*completed, *paths]
                result.extend(self._static_atob_cfg_throw_path(path) for path in paths)
                unknown_value = self._static_atob_cfg_unknown_semantic()
                iterated = self._static_atob_cfg_execute_iteration(
                    node,
                    body,
                    unknown_value,
                    paths,
                    binding,
                    scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
                iteration_exits, continuations = (
                    self._static_atob_cfg_partition_iteration_completions(
                        iterated,
                        label_targets,
                    )
                )
                result.extend(iteration_exits)
                for continuation in continuations:
                    compatible_entries = [
                        entry
                        for entry in paths
                        if not any(
                            token in dict(entry.conditions)
                            and dict(entry.conditions)[token] != required
                            for token, required in continuation.conditions
                        )
                    ]
                    for entry in compatible_entries:
                        repeated = _StaticAtobCfgPath(
                            self._join_static_atob_binding_states(
                                entry.state,
                                continuation.state,
                            ),
                            entry.conditions & continuation.conditions,
                            self._static_atob_cfg_with_completion(
                                continuation.semantic,
                                "normal",
                            ),
                        )
                        result.extend((repeated, self._static_atob_cfg_throw_path(repeated)))
                return self._static_atob_cfg_deduplicate(result)

            exits: list[_StaticAtobCfgPath] = []
            active = paths
            for value in values:
                if not active:
                    break
                iterated = self._static_atob_cfg_execute_iteration(
                    node,
                    body,
                    value,
                    active,
                    binding,
                    scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
                iteration_exits, active = self._static_atob_cfg_partition_iteration_completions(
                    iterated,
                    label_targets,
                )
                exits.extend(iteration_exits)
            return self._static_atob_cfg_deduplicate([*completed, *exits, *active])

        if node_type == "ForStatement":
            initializer = node.get("init")
            paths = (
                self._static_atob_cfg_execute_variable_declaration(
                    initializer,
                    paths,
                    binding,
                    scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
                if isinstance(initializer, dict)
                and initializer.get("type") == "VariableDeclaration"
                else self._static_atob_cfg_execute_expression(
                    initializer,
                    paths,
                    binding,
                    scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
            )
        if node_type == "DoWhileStatement":
            once = self._static_atob_cfg_execute_statement(
                body,
                paths,
                binding,
                scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            result = [
                _StaticAtobCfgPath(
                    path.state,
                    path.conditions,
                    self._static_atob_cfg_with_completion(path.semantic, "normal"),
                )
                for path in once
                if path.completion == "break" and path.completion_target is None
            ]
            result.extend(
                path
                for path in once
                if path.completion != "normal"
                and not (path.completion == "break" and path.completion_target is None)
                and not (
                    path.completion == "continue"
                    and (path.completion_target is None or path.completion_target in label_targets)
                )
            )
            test_inputs = [
                _StaticAtobCfgPath(
                    path.state,
                    path.conditions,
                    self._static_atob_cfg_with_completion(path.semantic, "normal"),
                )
                for path in once
                if path.completion == "normal"
                or path.completion == "continue"
                and (path.completion_target is None or path.completion_target in label_targets)
            ]
            tested = self._static_atob_cfg_execute_expression(
                node.get("test"),
                test_inputs,
                binding,
                scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            result.extend(path for path in tested if path.completion != "normal")
            normal = [path for path in tested if path.completion == "normal"]
            truthy, falsy = self._static_atob_cfg_branch(
                normal,
                node.get("test"),
                scope,
            )
            result.extend(falsy)
            if self._static_truthiness(node.get("test"), scope) is not True:
                result.extend(truthy)
            return self._static_atob_cfg_deduplicate(result)

        test = node.get("test")
        tested = self._static_atob_cfg_execute_expression(
            test,
            paths,
            binding,
            scope,
            frame,
            resolving=resolving,
            charged=charged,
        )
        result = [path for path in tested if path.completion != "normal"]
        normal = [path for path in tested if path.completion == "normal"]
        test_truthiness: bool | None
        if test is None:
            truthy, falsy = normal, []
            test_truthiness = True
        else:
            truthy, falsy = self._static_atob_cfg_branch(normal, test, scope)
            test_truthiness = self._static_truthiness(test, scope)
        result.extend(falsy)
        if not truthy:
            return self._static_atob_cfg_deduplicate(result)
        once = self._static_atob_cfg_execute_statement(
            body,
            truthy,
            binding,
            scope,
            frame,
            resolving=resolving,
            charged=charged,
        )
        result.extend(
            _StaticAtobCfgPath(
                path.state,
                path.conditions,
                self._static_atob_cfg_with_completion(path.semantic, "normal"),
            )
            for path in once
            if path.completion == "break" and path.completion_target is None
        )
        result.extend(
            path
            for path in once
            if path.completion != "normal"
            and not (path.completion == "break" and path.completion_target is None)
            and not (
                path.completion == "continue"
                and (path.completion_target is None or path.completion_target in label_targets)
            )
        )
        next_iteration = [
            _StaticAtobCfgPath(
                path.state,
                path.conditions,
                self._static_atob_cfg_with_completion(path.semantic, "normal"),
            )
            for path in once
            if path.completion == "normal"
            or path.completion == "continue"
            and (path.completion_target is None or path.completion_target in label_targets)
        ]
        if node_type == "ForStatement":
            next_iteration = self._static_atob_cfg_execute_expression(
                node.get("update"),
                next_iteration,
                binding,
                scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        result.extend(path for path in next_iteration if path.completion != "normal")
        if test_truthiness is not True:
            result.extend(path for path in next_iteration if path.completion == "normal")
        return self._static_atob_cfg_deduplicate(result)

    def _static_atob_cfg_execute_statement(
        self,
        node: Any,
        paths: list[_StaticAtobCfgPath],
        binding: _Binding,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
        charged: set[int],
    ) -> list[_StaticAtobCfgPath]:
        if not isinstance(node, dict) or not paths:
            return paths
        local_scope = self.node_scopes.get(id(node), scope)
        node_type = node.get("type")
        if node_type == "BlockStatement":
            statements = node.get("body")
            return self._static_atob_cfg_execute_statements(
                statements if isinstance(statements, list) else [],
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        if node_type == "ExpressionStatement":
            return self._static_atob_cfg_execute_expression(
                node.get("expression"),
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        if node_type == "VariableDeclaration":
            return self._static_atob_cfg_execute_variable_declaration(
                node,
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        if node_type == "IfStatement":
            if self._static_atob_cfg_statement_is_noop(node, local_scope):
                return paths
            tested = self._static_atob_cfg_execute_expression(
                node.get("test"),
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            completed = [path for path in tested if path.completion != "normal"]
            normal = [path for path in tested if path.completion == "normal"]
            truthy, falsy = self._static_atob_cfg_branch(
                normal,
                node.get("test"),
                local_scope,
            )
            consequent = self._static_atob_cfg_execute_statement(
                node.get("consequent"),
                truthy,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            alternate_node = node.get("alternate")
            alternate = (
                self._static_atob_cfg_execute_statement(
                    alternate_node,
                    falsy,
                    binding,
                    local_scope,
                    frame,
                    resolving=resolving,
                    charged=charged,
                )
                if isinstance(alternate_node, dict)
                else falsy
            )
            return self._static_atob_cfg_deduplicate([*completed, *consequent, *alternate])
        if node_type == "SwitchStatement":
            return self._static_atob_cfg_execute_switch(
                node,
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        if node_type == "TryStatement":
            return self._static_atob_cfg_execute_try(
                node,
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        if node_type in {
            "DoWhileStatement",
            "ForInStatement",
            "ForOfStatement",
            "ForStatement",
            "WhileStatement",
        }:
            return self._static_atob_cfg_execute_loop(
                node,
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
        if node_type == "ThrowStatement":
            evaluated = self._static_atob_cfg_execute_expression(
                node.get("argument"),
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            return [
                (
                    _StaticAtobCfgPath(
                        path.state,
                        path.conditions,
                        self._static_atob_cfg_with_completion(path.semantic, "throw"),
                    )
                    if path.completion == "normal"
                    else path
                )
                for path in evaluated
            ]
        if node_type == "BreakStatement":
            completion_target = self._static_atob_cfg_completion_target(node)
            return [
                _StaticAtobCfgPath(
                    path.state,
                    path.conditions,
                    self._static_atob_cfg_with_completion(
                        path.semantic,
                        "break",
                        completion_target=completion_target,
                    ),
                )
                for path in paths
            ]
        if node_type == "ContinueStatement":
            completion_target = self._static_atob_cfg_completion_target(node)
            return [
                _StaticAtobCfgPath(
                    path.state,
                    path.conditions,
                    self._static_atob_cfg_with_completion(
                        path.semantic,
                        "continue",
                        completion_target=completion_target,
                    ),
                )
                for path in paths
            ]
        if node_type == "ReturnStatement":
            projected = self._static_atob_cfg_execute_expression(
                node.get("argument"),
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            return [
                (
                    _StaticAtobCfgPath(
                        path.state,
                        path.conditions,
                        self._static_atob_cfg_with_completion(path.semantic, "return"),
                    )
                    if path.completion == "normal"
                    else path
                )
                for path in projected
            ]
        if node_type == "LabeledStatement":
            executed = self._static_atob_cfg_execute_statement(
                node.get("body"),
                paths,
                binding,
                local_scope,
                frame,
                resolving=resolving,
                charged=charged,
            )
            return self._static_atob_cfg_deduplicate(
                [
                    (
                        _StaticAtobCfgPath(
                            path.state,
                            path.conditions,
                            self._static_atob_cfg_with_completion(
                                path.semantic,
                                "normal",
                            ),
                        )
                        if path.completion == "break" and path.completion_target == id(node)
                        else path
                    )
                    for path in executed
                ]
            )
        if node_type in {
            "DebuggerStatement",
            "EmptyStatement",
            "FunctionDeclaration",
        }:
            return paths
        return paths

    def _static_atob_binding_cfg_state_before(
        self,
        binding: _Binding,
        use_node: dict[str, Any],
        use_scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int],
    ) -> _StaticAtobBindingState | None:
        frontier = self._static_atob_cfg_occurrence_frontier(
            binding,
            use_node,
            use_scope,
        )
        if frontier is None:
            return None
        binding_execution_scope = self._nearest_function_scope(binding.scope)
        binding_frame = (
            None
            if binding_execution_scope is self.root_scope
            else self._matching_frame_graph(binding_execution_scope, frame)
        )
        paths = self._static_atob_cfg_initial_paths(
            binding,
            binding_frame,
            resolving=resolving,
        )
        charged: set[int] = set()
        suffix_paths = self._static_atob_cfg_execute_declaration_suffix(
            frontier,
            paths,
            binding,
            binding.scope,
            binding_frame,
            resolving=resolving,
            charged=charged,
        )
        if suffix_paths is None:
            return None
        paths = suffix_paths
        if frontier.declaration_index < frontier.use_index:
            paths = self._static_atob_cfg_execute_statements(
                frontier.statements[frontier.declaration_index + 1 : frontier.use_index],
                paths,
                binding,
                binding.scope,
                binding_frame,
                resolving=resolving,
                charged=charged,
            )
            before_occurrence = self._static_atob_cfg_execute_before_occurrence(
                frontier.use_statement,
                paths,
                binding,
                binding.scope,
                binding_frame,
                frontier.use_ancestor_ids,
                resolving=resolving,
                charged=charged,
            )
            if before_occurrence is None:
                return None
            paths = before_occurrence
        if self.atob_trace_work_limit_hit:
            return _StaticAtobBindingState(
                "ambiguous",
                bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
                may_be_native=True,
            )
        reachable = [path.state for path in paths if path.completion == "normal"]
        if not reachable:
            initial_may_be_native = any(path.state.may_be_native for path in paths)
            return self._abrupt_static_atob_binding_state(
                may_be_native=initial_may_be_native,
            )
        result = reachable[0]
        for state in reachable[1:]:
            result = self._join_static_atob_binding_states(result, state)
        return result

    def _static_atob_binding_state_before(
        self,
        binding: _Binding,
        use_node: dict[str, Any],
        use_scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        resolving: set[int] | None = None,
    ) -> _StaticAtobBindingState:
        if resolving is None:
            resolving = set()
        if id(binding) in resolving:
            return _StaticAtobBindingState(
                "ambiguous",
                bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
            )
        writes = tuple(
            sorted(
                {
                    id(write): write
                    for write in binding.write_nodes
                    if self._effect_nodes_occur_before(
                        (write,),
                        use_node,
                        use_scope,
                        frame,
                    )
                }.values(),
                key=lambda write: self._effect_position(write, at_end=True),
            )
        )
        use_guard = self._atob_binding_path_guard(use_node, use_scope)
        lexically_uninitialized = self._binding_is_lexically_uninitialized_at(
            binding,
            use_node,
            use_scope,
        )
        cache_key = (
            id(binding),
            id(use_node),
            tuple(id(write) for write in writes),
            self._atob_frame_state_key(frame),
            use_guard,
            lexically_uninitialized,
        )
        cached = self.static_atob_binding_state_cache.get(cache_key)
        if cached is not None:
            return cached
        if lexically_uninitialized:
            result = self._abrupt_static_atob_binding_state(may_be_native=False)
            self.static_atob_binding_state_cache[cache_key] = result
            return result

        resolving.add(id(binding))
        try:
            binding_execution_scope = self._nearest_function_scope(binding.scope)
            binding_frame = (
                None
                if binding_execution_scope is self.root_scope
                else self._matching_frame_graph(binding_execution_scope, frame)
            )
            initial = (
                self._static_atob_binding_value_state(
                    binding.init,
                    binding.scope,
                    binding_frame,
                    depth=0,
                    resolving=resolving,
                )
                if isinstance(binding.init, dict)
                else self._custom_static_atob_binding_state()
            )
            if self._static_atob_cfg_requires(
                binding,
                writes,
                use_node,
                use_scope,
            ):
                cfg_result = self._static_atob_binding_cfg_state_before(
                    binding,
                    use_node,
                    use_scope,
                    frame,
                    resolving=resolving,
                )
                if cfg_result is not None:
                    self.static_atob_binding_state_cache[cache_key] = cfg_result
                    return cfg_result

            path_states: dict[
                frozenset[tuple[int, bool]],
                _StaticAtobBindingState,
            ] = {frozenset(use_guard): initial}
            write_guards = tuple(
                dict(
                    self._atob_binding_path_guard(
                        write,
                        self.node_scopes.get(id(write), binding.scope),
                        record_depth_exhaustion=False,
                    )
                )
                for write in writes
            )
            future_guard_tokens: list[frozenset[int]] = [frozenset()] * len(writes)
            live_guard_tokens = {token for token, _required in use_guard}
            for index in range(len(writes) - 1, -1, -1):
                future_guard_tokens[index] = frozenset(live_guard_tokens)
                live_guard_tokens.update(write_guards[index])

            for index, write in enumerate(writes):
                if not self._consume_atob_binding_state_work():
                    result = _StaticAtobBindingState(
                        "ambiguous",
                        bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
                        may_be_native=True,
                    )
                    self.static_atob_binding_state_cache[cache_key] = result
                    return result
                write_scope = self.node_scopes.get(id(write), binding.scope)
                write_guard = dict(self._atob_binding_path_guard(write, write_scope))
                write_execution_scope = self._nearest_function_scope(write_scope)
                write_frame = (
                    frame
                    if write_execution_scope is self._nearest_function_scope(use_scope)
                    else self._matching_frame_graph(write_execution_scope, frame)
                )
                retained_guard_tokens = future_guard_tokens[index]
                next_paths: dict[
                    frozenset[tuple[int, bool]],
                    _StaticAtobBindingState,
                ] = {}
                generated_candidates = 0
                for path_key, path_state in path_states.items():
                    path = dict(path_key)
                    guard_conflicts = any(
                        token in path and path[token] != required
                        for token, required in write_guard.items()
                    )
                    expanded = [path]
                    if not guard_conflicts:
                        for token in write_guard:
                            if token in path:
                                continue
                            expanded = [
                                {**candidate, token: choice}
                                for candidate in expanded
                                for choice in (False, True)
                            ]
                            if len(expanded) > self.atob_trace_work_limit:
                                self.atob_trace_work_limit_hit = True
                                result = _StaticAtobBindingState(
                                    "ambiguous",
                                    bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
                                    may_be_native=True,
                                )
                                self.static_atob_binding_state_cache[cache_key] = result
                                return result
                    for candidate in expanded:
                        generated_candidates += 1
                        if generated_candidates > 2 * self.atob_trace_work_limit:
                            self.atob_trace_work_limit_hit = True
                            result = _StaticAtobBindingState(
                                "ambiguous",
                                bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
                                may_be_native=True,
                            )
                            self.static_atob_binding_state_cache[cache_key] = result
                            return result
                        candidate_key = frozenset(
                            (token, required)
                            for token, required in candidate.items()
                            if token in retained_guard_tokens
                        )
                        candidate_state = (
                            self._apply_static_atob_binding_write(
                                path_state,
                                binding,
                                write,
                                write_frame,
                                resolving=resolving,
                            )
                            if all(
                                candidate.get(token) == required
                                for token, required in write_guard.items()
                            )
                            else path_state
                        )
                        prior = next_paths.get(candidate_key)
                        next_paths[candidate_key] = (
                            candidate_state
                            if prior is None
                            else self._join_static_atob_binding_states(
                                prior,
                                candidate_state,
                            )
                        )
                        if len(next_paths) > self.atob_trace_work_limit:
                            self.atob_trace_work_limit_hit = True
                            result = _StaticAtobBindingState(
                                "ambiguous",
                                bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
                                may_be_native=True,
                            )
                            self.static_atob_binding_state_cache[cache_key] = result
                            return result
                path_states = next_paths
            states = iter(path_states.values())
            result = next(
                states,
                self._abrupt_static_atob_binding_state(
                    may_be_native=initial.may_be_native,
                ),
            )
            for state in states:
                result = self._join_static_atob_binding_states(result, state)
            self.static_atob_binding_state_cache[cache_key] = result
            return result
        finally:
            resolving.remove(id(binding))

    def _receiver_write_value_state(
        self,
        binding: _Binding,
        node: dict[str, Any],
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> _AtobReceiverState:
        if node.get("type") != "AssignmentExpression" or node.get("operator") != "=":
            return "ambiguous"
        target = node.get("left")
        if not isinstance(target, dict) or target.get("type") != "Identifier":
            return "ambiguous"
        target_scope = self.node_scopes.get(id(target), binding.scope)
        target_name = target.get("name")
        if (
            not isinstance(target_name, str)
            or self._lookup_binding(target_name, target_scope) is not binding
        ):
            return "ambiguous"
        write_scope = self.node_scopes.get(id(node), binding.scope)
        write_execution_scope = self._nearest_function_scope(write_scope)
        write_frame = (
            None
            if write_execution_scope is self.root_scope
            else self._matching_frame_graph(write_execution_scope, frame)
        )
        return self._atob_receiver_state(
            node.get("right"),
            write_scope,
            write_frame,
            depth=depth + 1,
            budget=budget,
            resolving=resolving,
        )

    def _receiver_binding_state_before(
        self,
        binding: _Binding,
        use_node: dict[str, Any],
        use_scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> _AtobReceiverState:
        if id(binding) in resolving:
            return "ambiguous"
        if binding.declaration_start >= self._range_start(use_node):
            return "valid" if binding.kind == "var" else "ambiguous"
        resolving.add(id(binding))
        try:
            state: _AtobReceiverState
            if isinstance(binding.init, dict):
                binding_execution_scope = self._nearest_function_scope(binding.scope)
                binding_frame = (
                    None
                    if binding_execution_scope is self.root_scope
                    else self._matching_frame_graph(binding_execution_scope, frame)
                )
                state = self._atob_receiver_state(
                    binding.init,
                    binding.scope,
                    binding_frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            else:
                state = "valid"

            writes = sorted(
                {
                    id(write): write
                    for write in binding.write_nodes
                    if self._effect_nodes_occur_before(
                        (write,),
                        use_node,
                        use_scope,
                        frame,
                    )
                }.values(),
                key=lambda write: self._effect_position(write, at_end=True),
            )
            for write in writes:
                after = self._receiver_write_value_state(
                    binding,
                    write,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
                write_scope = self.node_scopes.get(id(write), binding.scope)
                state = (
                    self._join_atob_receiver_state(state, after)
                    if self._node_execution_is_conditional(write, write_scope)
                    else after
                )
            return state
        finally:
            resolving.remove(id(binding))

    def _atob_receiver_state(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int = 0,
        budget: list[int] | None = None,
        resolving: set[int] | None = None,
    ) -> _AtobReceiverState:
        if budget is None:
            budget = [0]
        if resolving is None:
            resolving = set()
        if not isinstance(node, dict):
            return "ambiguous"
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return "ambiguous"
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return "ambiguous"
        cache_key = (
            id(node),
            id(scope),
            self._atob_frame_state_key(frame),
        )
        if not resolving:
            cached = self.receiver_state_cache.get(cache_key)
            if cached is not None:
                return cached

        node_type = node.get("type")
        result: _AtobReceiverState
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            result = self._atob_receiver_state(
                node.get("expression"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        elif node_type == "SequenceExpression":
            expressions = node.get("expressions")
            result = (
                self._atob_receiver_state(
                    expressions[-1],
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
                if isinstance(expressions, list) and expressions
                else "ambiguous"
            )
        elif node_type == "ConditionalExpression":
            truthiness = self._static_truthiness(node.get("test"), scope)
            if truthiness is True:
                selected = node.get("consequent")
                result = self._atob_receiver_state(
                    selected,
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            elif truthiness is False:
                selected = node.get("alternate")
                result = self._atob_receiver_state(
                    selected,
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            else:
                left = self._atob_receiver_state(
                    node.get("consequent"),
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=set(resolving),
                )
                right = self._atob_receiver_state(
                    node.get("alternate"),
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=set(resolving),
                )
                result = self._join_atob_receiver_state(left, right)
        elif node_type == "LogicalExpression":
            left = self._atob_receiver_state(
                node.get("left"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=set(resolving),
            )
            right = self._atob_receiver_state(
                node.get("right"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=set(resolving),
            )
            result = self._join_atob_receiver_state(left, right)
        elif node_type == "Identifier":
            name = node.get("name")
            binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
            if binding is not None and binding.kind == "parameter":
                projection = self._parameter_projection(binding, frame)
                result = (
                    self._atob_receiver_state(
                        projection.node,
                        projection.scope,
                        projection.frame,
                        depth=depth + 1,
                        budget=budget,
                        resolving=resolving,
                    )
                    if projection is not None
                    else "ambiguous"
                )
            elif binding is not None and binding.kind in {"const", "let", "var"}:
                result = self._receiver_binding_state_before(
                    binding,
                    node,
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            elif binding is None and name in {*_ATOB_GLOBAL_HOSTS, "undefined"}:
                result = "valid"
            else:
                result = "ambiguous"
        elif node_type == "Literal":
            result = "valid" if node.get("value") is None else "invalid"
        elif node_type == "UnaryExpression":
            result = "valid" if node.get("operator") == "void" else "invalid"
        elif node_type == "AssignmentExpression":
            result = self._atob_receiver_state(
                node.get("right"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        elif node_type == "MemberExpression" and self._is_global_host(node, scope):
            result = "valid"
        elif node_type in {
            "ArrayExpression",
            "ArrowFunctionExpression",
            "BinaryExpression",
            "ClassExpression",
            "FunctionExpression",
            "NewExpression",
            "ObjectExpression",
            "TemplateLiteral",
            "UpdateExpression",
        }:
            result = "invalid"
        else:
            result = "ambiguous"
        if not resolving:
            self.receiver_state_cache[cache_key] = result
        return result

    def _is_global_atob_target(self, node: Any, scope: _Scope) -> bool:
        if not isinstance(node, dict):
            return False
        if node.get("type") == "Identifier":
            return node.get("name") == "atob" and self._lookup_binding("atob", scope) is None
        if node.get("type") != "MemberExpression" or not self._is_global_host(
            node.get("object"), scope
        ):
            return False
        member = self._resolved_member_name(node, scope)
        return member is None or member == "atob"

    def _resolve_callable_intrinsic_objects(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> _CallableIntrinsicResolution:
        if not isinstance(node, dict):
            return _CallableIntrinsicResolution(frozenset(), False)
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return _CallableIntrinsicResolution(frozenset(), False)
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return _CallableIntrinsicResolution(frozenset(), False)

        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._resolve_callable_intrinsic_objects(
                node.get("expression"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            if not isinstance(expressions, list) or not expressions:
                return _CallableIntrinsicResolution(frozenset(), False)
            return self._resolve_callable_intrinsic_objects(
                expressions[-1],
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "ConditionalExpression":
            truthiness = self._static_truthiness(node.get("test"), scope)
            if truthiness is not None:
                selected = node.get("consequent" if truthiness else "alternate")
                return self._resolve_callable_intrinsic_objects(
                    selected,
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            consequent = self._resolve_callable_intrinsic_objects(
                node.get("consequent"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=set(resolving),
            )
            alternate = self._resolve_callable_intrinsic_objects(
                node.get("alternate"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=set(resolving),
            )
            return _CallableIntrinsicResolution(
                consequent.objects | alternate.objects,
                consequent.complete and alternate.complete,
            )
        if node_type == "AssignmentExpression" and node.get("operator") == "=":
            return self._resolve_callable_intrinsic_objects(
                node.get("right"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "MemberExpression":
            projection = self._projected_aggregate_member(
                node,
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                allow_object_member_observation=True,
            )
            if projection is not None:
                return self._resolve_callable_intrinsic_objects(
                    projection.node,
                    projection.scope,
                    projection.frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            member = self._resolved_member_name(node, scope)
            owner = node.get("object")
            intrinsic_member: _CallableIntrinsicObject | None
            if member == "Function":
                intrinsic_member = "Function"
            elif member == "Object":
                intrinsic_member = "Object"
            elif member == "Reflect":
                intrinsic_member = "Reflect"
            else:
                intrinsic_member = None
            if intrinsic_member is not None and self._is_global_host(owner, scope):
                return _CallableIntrinsicResolution(
                    frozenset({intrinsic_member}),
                    True,
                )
            owner_resolution = self._resolve_callable_intrinsic_objects(
                owner,
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
            if member == "prototype" and owner_resolution.objects == frozenset({"Function"}):
                return _CallableIntrinsicResolution(
                    frozenset({"Function.prototype"}),
                    owner_resolution.complete,
                )
            if owner_resolution.complete:
                return _CallableIntrinsicResolution(frozenset(), True)
            return _CallableIntrinsicResolution(frozenset(), False)
        if node_type == "Identifier":
            name = node.get("name")
            if not isinstance(name, str):
                return _CallableIntrinsicResolution(frozenset(), False)
            binding = self._lookup_binding(name, scope)
            if binding is None:
                intrinsic_name: _CallableIntrinsicObject | None
                if name == "Function":
                    intrinsic_name = "Function"
                elif name == "Object":
                    intrinsic_name = "Object"
                elif name == "Reflect":
                    intrinsic_name = "Reflect"
                else:
                    intrinsic_name = None
                if intrinsic_name is not None:
                    return _CallableIntrinsicResolution(frozenset({intrinsic_name}), True)
                return _CallableIntrinsicResolution(frozenset(), True)
            if binding.kind == "parameter":
                projection = self._parameter_projection(binding, frame)
                if projection is None:
                    return _CallableIntrinsicResolution(frozenset(), False)
                return self._resolve_callable_intrinsic_objects(
                    projection.node,
                    projection.scope,
                    projection.frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            if binding.kind not in {"const", "let", "var"} or id(binding) in resolving:
                return _CallableIntrinsicResolution(frozenset(), False)
            current = self._exact_binding_value_before(binding, node, scope, frame)
            if current is None:
                return _CallableIntrinsicResolution(frozenset(), False)
            value, value_scope = current
            resolving.add(id(binding))
            try:
                return self._resolve_callable_intrinsic_objects(
                    value,
                    value_scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            finally:
                resolving.remove(id(binding))
        if node_type in {
            "ArrayExpression",
            "ArrowFunctionExpression",
            "ClassExpression",
            "FunctionExpression",
            "Literal",
            "NewExpression",
            "ObjectExpression",
            "TemplateLiteral",
        }:
            return _CallableIntrinsicResolution(frozenset(), True)
        return _CallableIntrinsicResolution(frozenset(), False)

    def _exact_callable_intrinsic_object(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> _CallableIntrinsicObject | None:
        resolution = self._resolve_callable_intrinsic_objects(
            node,
            scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if not resolution.complete or len(resolution.objects) != 1:
            return None
        return next(iter(resolution.objects))

    def _resolve_builtin_method_capture(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> _ResolvedBuiltinMethod | None:
        if not isinstance(node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._resolve_builtin_method_capture(
                node.get("expression"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            if not isinstance(expressions, list) or not expressions:
                return None
            return self._resolve_builtin_method_capture(
                expressions[-1],
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "ConditionalExpression":
            truthiness = self._static_truthiness(node.get("test"), scope)
            if truthiness is not None:
                return self._resolve_builtin_method_capture(
                    node.get("consequent" if truthiness else "alternate"),
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            consequent = self._resolve_builtin_method_capture(
                node.get("consequent"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=set(resolving),
            )
            alternate = self._resolve_builtin_method_capture(
                node.get("alternate"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=set(resolving),
            )
            if (
                consequent is None
                or alternate is None
                or (consequent.owner, consequent.method) != (alternate.owner, alternate.method)
            ):
                return None
            return _ResolvedBuiltinMethod(
                consequent.owner,
                consequent.method,
                node,
                scope,
                frame,
            )
        if node_type == "MemberExpression":
            projection = self._projected_aggregate_member(
                node,
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                allow_object_member_observation=True,
            )
            if projection is not None:
                return self._resolve_builtin_method_capture(
                    projection.node,
                    projection.scope,
                    projection.frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            owner = self._exact_callable_intrinsic_object(node.get("object"), scope, frame)
            method = self._resolved_member_name(node, scope)
            if owner == "Object":
                builtin_owner: Literal["Object", "Reflect"] = "Object"
            elif owner == "Reflect":
                builtin_owner = "Reflect"
            else:
                return None
            if not isinstance(method, str):
                return None
            return _ResolvedBuiltinMethod(builtin_owner, method, node, scope, frame)
        if node_type != "Identifier":
            return None
        name = node.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if binding is not None and binding.kind == "parameter":
            projection = self._parameter_projection(binding, frame)
            if projection is None:
                return None
            return self._resolve_builtin_method_capture(
                projection.node,
                projection.scope,
                projection.frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or id(binding) in resolving
        ):
            return None
        current = self._exact_binding_value_before(binding, node, scope, frame)
        if current is None:
            return None
        value, value_scope = current
        resolving.add(id(binding))
        try:
            return self._resolve_builtin_method_capture(
                value,
                value_scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    def _resolve_builtin_object(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> str | None:
        if not isinstance(node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None
        if node.get("type") == "SequenceExpression":
            expressions = node.get("expressions", [])
            if not isinstance(expressions, list) or not expressions:
                return None
            return self._resolve_builtin_object(
                expressions[-1],
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node.get("type") != "Identifier":
            return None
        name = node.get("name")
        if not isinstance(name, str):
            return None
        binding = self._lookup_binding(name, scope)
        if binding is None:
            return name if name in {"Object", "Reflect"} else None
        if (
            binding.kind not in {"const", "let", "var"}
            or not self._binding_is_stable_at(binding, node, scope)
            or id(binding) in resolving
        ):
            return None
        resolving.add(id(binding))
        try:
            return self._resolve_builtin_object(
                binding.init,
                binding.scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    def _global_object_method(
        self,
        callee: Any,
        scope: _Scope,
        *,
        frame: _AtobInvocationFrame | None = None,
        depth: int = 0,
        budget: list[int] | None = None,
        resolving: set[int] | None = None,
    ) -> tuple[str, str] | None:
        if budget is None:
            budget = [0]
        if resolving is None:
            resolving = set()
        capture = self._resolve_builtin_method_capture(
            callee,
            scope,
            frame,
            depth=depth,
            budget=budget,
            resolving=resolving,
        )
        return (capture.owner, capture.method) if capture is not None else None

    def _global_object_method_capture(
        self,
        callee: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> _ResolvedBuiltinMethod | None:
        return self._resolve_builtin_method_capture(
            callee,
            scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )

    @staticmethod
    def _literal_string(node: Any) -> str | None:
        if not isinstance(node, dict) or node.get("type") != "Literal":
            return None
        value = node.get("value")
        return value if isinstance(value, str) else None

    @staticmethod
    def _exact_with_properties(node: Any) -> dict[str, dict[str, Any]] | None:
        if not isinstance(node, dict) or node.get("type") != "ObjectExpression":
            return None
        result: dict[str, dict[str, Any]] = {}
        for prop in node.get("properties", []):
            if (
                not isinstance(prop, dict)
                or prop.get("type") != "Property"
                or prop.get("computed")
                or prop.get("kind", "init") != "init"
            ):
                return None
            name = _static_property_name(prop)
            value = prop.get("value")
            if (
                not isinstance(name, str)
                or not name
                or name == "__proto__"
                or not isinstance(value, dict)
            ):
                return None
            result[name] = value
        return result

    @staticmethod
    def _unwrap_parenthesized(node: Any) -> Any:
        current = node
        while isinstance(current, dict) and current.get("type") in {
            "ChainExpression",
            "ParenthesizedExpression",
        }:
            current = current.get("expression")
        return current

    def _resolve_eval_effective_call(
        self,
        callable_node: Any,
        supplied_arguments: list[Any],
        scope: _Scope,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> list[Any] | None:
        if not isinstance(callable_node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None

        current = self._unwrap_parenthesized(callable_node)
        if not isinstance(current, dict):
            return None
        node_type = current.get("type")
        if node_type == "SequenceExpression":
            expressions = current.get("expressions")
            if (
                not isinstance(expressions, list)
                or not expressions
                or not all(
                    isinstance(prefix, dict) and prefix.get("type") == "Literal"
                    for prefix in expressions[:-1]
                )
            ):
                return None
            return self._resolve_eval_effective_call(
                expressions[-1],
                supplied_arguments,
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "Identifier":
            name = current.get("name")
            if not isinstance(name, str):
                return None
            binding = self._lookup_binding(name, scope)
            if name == "eval" and binding is None:
                return supplied_arguments
            if (
                binding is None
                or binding.kind not in {"const", "let", "var"}
                or not self._binding_is_stable_at(binding, current, scope)
                or id(binding) in resolving
            ):
                return None
            resolving.add(id(binding))
            try:
                return self._resolve_eval_effective_call(
                    binding.init,
                    supplied_arguments,
                    binding.scope,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            finally:
                resolving.remove(id(binding))
        if node_type == "MemberExpression":
            member_name = self._resolved_member_name(current, scope)
            if member_name == "eval" and self._is_global_host(
                current.get("object"),
                scope,
            ):
                return supplied_arguments
            if member_name == "call" and supplied_arguments:
                return self._resolve_eval_effective_call(
                    current.get("object"),
                    supplied_arguments[1:],
                    scope,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            return None
        if node_type != "CallExpression":
            return None
        callee = self._unwrap_parenthesized(current.get("callee"))
        if (
            not isinstance(callee, dict)
            or callee.get("type") != "MemberExpression"
            or self._resolved_member_name(callee, scope) != "bind"
        ):
            return None
        bound_arguments = current.get("arguments")
        if not isinstance(bound_arguments, list) or not bound_arguments:
            return None
        return self._resolve_eval_effective_call(
            callee.get("object"),
            [*bound_arguments[1:], *supplied_arguments],
            scope,
            depth=depth + 1,
            budget=budget,
            resolving=resolving,
        )

    def _eval_call_resolution(
        self,
        node: Any,
        scope: _Scope,
    ) -> _ResolvedEvalCall | None:
        if not isinstance(node, dict) or node.get("type") != "CallExpression":
            return None
        arguments = node.get("arguments")
        if not isinstance(arguments, list):
            return None
        callee = self._unwrap_parenthesized(node.get("callee"))
        direct = bool(
            isinstance(callee, dict)
            and callee.get("type") == "Identifier"
            and callee.get("name") == "eval"
            and self._lookup_binding("eval", scope) is None
            and not node.get("optional")
            and not callee.get("optional")
        )
        effective_arguments = self._resolve_eval_effective_call(
            callee,
            arguments,
            scope,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if effective_arguments is None:
            return None
        argument = effective_arguments[0] if effective_arguments else None
        return _ResolvedEvalCall(
            "direct" if direct else "indirect",
            (
                argument
                if isinstance(argument, dict) and argument.get("type") != "SpreadElement"
                else None
            ),
        )

    def _syntactic_eval_source_argument(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> dict[str, Any] | None:
        arguments = node.get("arguments")
        if not isinstance(arguments, list) or not arguments:
            return None
        callee = self._unwrap_parenthesized(node.get("callee"))
        is_eval_named = bool(
            isinstance(callee, dict)
            and (
                callee.get("type") == "Identifier"
                and callee.get("name") == "eval"
                or callee.get("type") == "MemberExpression"
                and self._resolved_member_name(callee, scope) == "eval"
            )
        )
        argument = arguments[0]
        return (
            argument
            if is_eval_named
            and isinstance(argument, dict)
            and argument.get("type") != "SpreadElement"
            else None
        )

    def _eval_call_analysis(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> tuple[_ResolvedEvalCall, DirectEvalVarBindingAnalysis] | None:
        cached = self.eval_call_analysis_cache.get(id(node))
        if cached is not None:
            return cached
        resolution = self._eval_call_resolution(node, scope)
        if resolution is None:
            return None
        argument = resolution.argument
        resolved = (
            self._resolve(
                argument,
                scope,
                depth=0,
                budget=[0],
                resolving=set(),
            )
            if isinstance(argument, dict)
            else None
        )
        analysis = analyze_sloppy_direct_eval_var_bindings(
            resolved.value if resolved is not None else argument,
            max_source_chars=_MAX_STATIC_VALUE_LENGTH,
            max_ast_nodes=_MAX_STATIC_RESOLVE_NODES,
        )
        if analysis.kind == "exact" and resolved is not None:
            self.eval_source_literal_keys.update(resolved.literal_keys)
        result = (resolution, analysis)
        self.eval_call_analysis_cache[id(node)] = result
        return result

    def _record_eval_analysis_loss(
        self,
        analysis: DirectEvalVarBindingAnalysis,
    ) -> None:
        if analysis.kind == "unresolved":
            self.direct_eval_incomplete_reasons.add("eval_source_unresolved")
        elif analysis.kind == "limit_exhausted":
            self.direct_eval_incomplete_reasons.add("eval_scope_limit_exhausted")

    def _eval_atob_effects(
        self,
        resolution: _ResolvedEvalCall,
        analysis: DirectEvalVarBindingAnalysis,
        scope: _Scope,
    ) -> tuple[bool, bool]:
        """Return global-mutation and local-barrier effects for one eval call."""

        if analysis.kind in {"no_eval", "invalid"}:
            return False, False
        if analysis.kind in {"unresolved", "limit_exhausted"}:
            self._record_eval_analysis_loss(analysis)
            return True, True

        definite_global_member = any(
            property_name == "atob" for _host, property_name in analysis.global_member_writes
        )
        possible_global_member = any(
            property_name == "atob"
            for _host, property_name in analysis.possible_global_member_writes
        )
        definite_bare = "atob" in analysis.bare_writes
        possible_bare = "atob" in analysis.possible_bare_writes
        direct_binding = (
            self._lookup_binding("atob", scope) if resolution.form == "direct" else None
        )
        bare_is_global = resolution.form == "indirect" or direct_binding is None
        execution_scope = self._nearest_function_scope(scope)
        direct_names_apply = (
            resolution.form == "direct"
            and id(execution_scope) not in self.strict_execution_scope_ids
            and not self._scope_has_class_strictness(scope)
        )
        declared_local = direct_names_apply and "atob" in analysis.names
        declared_global = resolution.form == "indirect" and "atob" in analysis.names
        completion_ambiguous = analysis.completion_outcomes == frozenset({"normal", "throw"})
        ambiguous = bool(
            analysis.has_unknown_effects
            or possible_global_member
            or possible_bare
            or completion_ambiguous
        )
        if ambiguous:
            self.direct_eval_incomplete_reasons.add("static_atob_origin_ambiguous")

        global_effect = bool(
            definite_global_member
            or declared_global
            or definite_bare
            and bare_is_global
            or ambiguous
            and (
                analysis.has_unknown_effects
                or completion_ambiguous
                or possible_global_member
                or possible_bare
                and bare_is_global
            )
        )
        local_barrier = bool(declared_local or definite_bare and not bare_is_global or ambiguous)
        return global_effect, local_barrier

    def _object_may_have_atob_property(self, node: Any) -> bool:
        if not isinstance(node, dict) or node.get("type") != "ObjectExpression":
            return True
        for prop in node.get("properties", []):
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                return True
            name = _static_property_name(prop)
            if name is None or name == "atob":
                return True
        return False

    def _call_mutates_global_atob(self, node: dict[str, Any], scope: _Scope) -> bool:
        eval_analysis = self._eval_call_analysis(node, scope)
        if eval_analysis is not None:
            resolution, analysis = eval_analysis
            global_effect, _local_barrier = self._eval_atob_effects(
                resolution,
                analysis,
                scope,
            )
            return global_effect
        method = self._global_object_method(node.get("callee"), scope)
        arguments = node.get("arguments")
        if method is None or not isinstance(arguments, list) or not arguments:
            return False
        if not self._is_global_host(arguments[0], scope):
            return False
        owner, name = method
        if (owner, name) in {
            ("Object", "defineProperty"),
            ("Reflect", "set"),
        } and len(arguments) >= 2:
            property_name = self._literal_string(arguments[1])
            return property_name is None or property_name == "atob"
        if (owner, name) == ("Object", "defineProperties") and len(arguments) >= 2:
            return self._object_may_have_atob_property(arguments[1])
        if (owner, name) == ("Object", "assign"):
            return any(self._object_may_have_atob_property(argument) for argument in arguments[1:])
        return False

    def _collect_atob_mutations(self) -> None:
        mutations: set[tuple[int, _EffectPosition]] = set()
        collected: list[tuple[_Scope, _EffectPosition]] = []
        nodes_by_scope: dict[int, list[dict[str, Any]]] = {}
        for node in self.nodes:
            if id(node) not in self.effect_reachable_node_ids:
                continue
            node_type = node.get("type")
            scope = self.node_scopes.get(id(node), self.root_scope)
            mutated = False
            if node_type == "AssignmentExpression":
                mutated = self._is_global_atob_target(node.get("left"), scope)
            elif node_type == "UpdateExpression":
                mutated = self._is_global_atob_target(node.get("argument"), scope)
            elif node_type == "UnaryExpression" and node.get("operator") == "delete":
                mutated = self._is_global_atob_target(node.get("argument"), scope)
            elif node_type == "CallExpression":
                mutated = self._call_mutates_global_atob(node, scope)
            if not mutated:
                continue
            execution_scope = self._nearest_function_scope(scope)
            position = self._effect_position(node, at_end=True)
            key = (id(execution_scope), position)
            if key in mutations:
                continue
            mutations.add(key)
            collected.append((execution_scope, position))
            nodes_by_scope.setdefault(id(execution_scope), []).append(node)
        self.atob_mutations = sorted(
            collected,
            key=lambda item: (item[1], id(item[0])),
        )
        positions_by_scope: dict[int, list[_EffectPosition]] = {}
        for mutation_scope, position in self.atob_mutations:
            positions_by_scope.setdefault(id(mutation_scope), []).append(position)
        self.atob_mutation_positions = {
            scope_id: tuple(sorted(positions)) for scope_id, positions in positions_by_scope.items()
        }
        self.atob_mutation_nodes_by_scope = {
            scope_id: tuple(
                sorted(nodes, key=lambda candidate: self._effect_position(candidate, at_end=True))
            )
            for scope_id, nodes in nodes_by_scope.items()
        }

    def _collect_direct_eval_barriers(self) -> None:
        positions_by_scope: dict[int, list[_EffectPosition]] = {}
        nodes_by_scope: dict[int, list[dict[str, Any]]] = {}
        for node in self.nodes:
            if (
                id(node) not in self.effect_reachable_node_ids
                or node.get("type") != "CallExpression"
            ):
                continue
            scope = self.node_scopes.get(id(node), self.root_scope)
            syntactic_argument = self._syntactic_eval_source_argument(node, scope)
            if syntactic_argument is not None:
                resolved_source = self._resolve(
                    syntactic_argument,
                    scope,
                    depth=0,
                    budget=[0],
                    resolving=set(),
                )
                if resolved_source is not None:
                    self.eval_source_literal_keys.update(resolved_source.literal_keys)
            eval_analysis = self._eval_call_analysis(node, scope)
            if eval_analysis is None:
                continue
            resolution, analysis = eval_analysis
            execution_scope = self._nearest_function_scope(scope)
            _global_effect, local_barrier = self._eval_atob_effects(
                resolution,
                analysis,
                scope,
            )
            if not local_barrier:
                continue
            positions_by_scope.setdefault(id(execution_scope), []).append(
                self._effect_position(node, at_end=True)
            )
            nodes_by_scope.setdefault(id(execution_scope), []).append(node)
        self.direct_eval_barrier_positions = {
            scope_id: tuple(sorted(positions)) for scope_id, positions in positions_by_scope.items()
        }
        self.direct_eval_barrier_nodes_by_scope = {
            scope_id: tuple(
                sorted(nodes, key=lambda candidate: self._effect_position(candidate, at_end=True))
            )
            for scope_id, nodes in nodes_by_scope.items()
        }

    def _direct_eval_poisoned_before(
        self,
        execution_scope: _Scope,
        position: _EffectPosition,
        *,
        resolving: set[int] | None = None,
        depth: int = 0,
    ) -> bool:
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return True
        if resolving is None:
            resolving = set()
        cache_key = (id(execution_scope), position)
        if cache_key in self.eval_poison_query_cache:
            return self.eval_poison_query_cache[cache_key]
        barriers = self.direct_eval_barrier_positions.get(
            id(execution_scope),
            (),
        )
        if bisect_left(barriers, position):
            self.eval_poison_query_cache[cache_key] = True
            return True
        if execution_scope is self.root_scope:
            self.eval_poison_query_cache[cache_key] = False
            return False
        scope_id = id(execution_scope)
        if scope_id in resolving:
            return True
        resolving.add(scope_id)
        try:
            incoming = self.atob_incoming_invocations.get(scope_id, ())
            if incoming:
                result = all(
                    self._direct_eval_poisoned_before(
                        caller_scope,
                        invocation_position,
                        resolving=resolving,
                        depth=depth + 1,
                    )
                    for caller_scope, invocation_position in incoming
                )
            else:
                parent = execution_scope.parent
                if parent is None:
                    result = False
                else:
                    parent_execution_scope = self._nearest_function_scope(parent)
                    anchor = self.execution_scope_anchors.get(
                        scope_id,
                        (0, 0, 0, 0),
                    )
                    result = self._direct_eval_poisoned_before(
                        parent_execution_scope,
                        anchor,
                        resolving=resolving,
                        depth=depth + 1,
                    )
            self.eval_poison_query_cache[cache_key] = result
            return result
        finally:
            resolving.remove(scope_id)

    @staticmethod
    def _parameter_projection(
        binding: _Binding,
        frame: _AtobInvocationFrame | None,
    ) -> _ArgumentProjection | None:
        pending = [frame] if frame is not None else []
        seen: set[int] = set()
        while pending:
            current = pending.pop()
            if id(current) in seen:
                continue
            seen.add(id(current))
            projection = current.parameter_projections.get(id(binding))
            if projection is not None:
                return projection
            if current.caller_frame is not None:
                pending.append(current.caller_frame)
            if current.lexical_capture_frame is not None:
                pending.append(current.lexical_capture_frame)
        return None

    def _resolve_invoked_function(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
        frame: _AtobInvocationFrame | None = None,
    ) -> _Scope | None:
        if not isinstance(node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None

        node_type = node.get("type")
        if node_type in {"FunctionExpression", "ArrowFunctionExpression"}:
            return self.function_node_scopes.get(id(node))
        if node_type in {"ChainExpression", "ParenthesizedExpression"}:
            return self._resolve_invoked_function(
                node.get("expression"),
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions", [])
            if not isinstance(expressions, list) or not expressions:
                return None
            return self._resolve_invoked_function(
                expressions[-1],
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
            )
        if node_type == "ConditionalExpression":
            truthiness = self._static_truthiness(node.get("test"), scope)
            selected = (
                node.get("consequent")
                if truthiness is True
                else node.get("alternate")
                if truthiness is False
                else None
            )
            return self._resolve_invoked_function(
                selected,
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
            )
        if node_type == "MemberExpression":
            member_name = self._resolved_member_name(node, scope)
            if member_name in {"call", "apply"}:
                return self._resolve_invoked_function(
                    node.get("object"),
                    scope,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                    frame=frame,
                )
            return self._resolve_object_method_function(
                node.get("object"),
                member_name,
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
            )
        if node_type != "Identifier":
            return None

        name = node.get("name")
        if not isinstance(name, str):
            return None
        binding = self._lookup_binding(name, scope)
        if binding is not None and binding.kind == "parameter":
            projection = self._parameter_projection(binding, frame)
            if projection is None:
                return None
            return self._resolve_invoked_function(
                projection.node,
                projection.scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=projection.frame,
            )
        if binding is None or binding.mutable:
            return None
        if binding.function_scope is not None:
            return (
                None
                if self._binding_has_prior_write(binding, node, scope)
                else binding.function_scope
            )
        if (
            binding.kind not in {"const", "let", "var"}
            or not self._binding_is_stable_at(binding, node, scope)
            or id(binding) in resolving
        ):
            return None

        resolving.add(id(binding))
        try:
            return self._resolve_invoked_function(
                binding.init,
                binding.scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
            )
        finally:
            resolving.remove(id(binding))

    def _function_scope_is_constructable(self, execution_scope: _Scope | None) -> bool:
        if execution_scope is None:
            return False
        function_node = self.function_scope_nodes.get(id(execution_scope))
        if (
            not isinstance(function_node, dict)
            or function_node.get("type") not in {"FunctionDeclaration", "FunctionExpression"}
            or function_node.get("async", False)
            or function_node.get("generator", False)
        ):
            return False
        parent = self.parents.get(id(function_node))
        return not (
            isinstance(parent, dict)
            and (
                parent.get("type") == "MethodDefinition"
                or parent.get("type") in {"Property", "PropertyDefinition"}
                and parent.get("method", False)
            )
        )

    def _function_scope_call_mode(
        self,
        execution_scope: _Scope | None,
    ) -> Literal["async", "async_generator", "generator", "sync"]:
        if execution_scope is None:
            return "sync"
        function_node = self.function_scope_nodes.get(id(execution_scope))
        if not isinstance(function_node, dict):
            return "sync"
        if function_node.get("async", False) and function_node.get("generator", False):
            return "async_generator"
        if function_node.get("generator", False):
            return "generator"
        if function_node.get("async", False):
            return "async"
        return "sync"

    def _consume_atob_continuation_work(self) -> bool:
        """Charge one unique iterator/Promise transition against the shared trace limit."""
        self.atob_continuation_work += 1
        if self.atob_continuation_work <= self.atob_trace_work_limit:
            return True
        self.atob_continuation_work_limit_hit = True
        self.atob_trace_work_limit_hit = True
        return False

    def _mark_atob_continuation_ambiguous(self) -> None:
        self.atob_continuation_origin_ambiguous = True
        self.static_atob_origin_ambiguous = True

    def _atob_intrinsic_promise_method(
        self,
        node: Any,
        scope: _Scope,
    ) -> Literal["resolve", "reject"] | None:
        if not isinstance(node, dict) or node.get("type") != "MemberExpression":
            return None
        owner = node.get("object")
        if (
            not isinstance(owner, dict)
            or owner.get("type") != "Identifier"
            or owner.get("name") != "Promise"
            or self._lookup_binding("Promise", scope) is not None
        ):
            return None
        member_name = self._resolved_member_name(node, scope)
        if member_name == "resolve":
            return "resolve"
        if member_name == "reject":
            return "reject"
        return None

    def _atob_projection_member(
        self,
        projection: _ArgumentProjection,
        member_name: str,
    ) -> _ArgumentProjection | None:
        return next(
            (
                member_projection
                for name, member_projection in projection.member_projections
                if name == member_name
            ),
            None,
        )

    def _atob_promise_projection(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int = 0,
        resolving: set[tuple[int, int]] | None = None,
    ) -> _AtobPromiseProjection | None:
        """Resolve a bounded exact Promise settlement without executing source code."""
        if not isinstance(node, dict):
            return None
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return None
        if resolving is None:
            resolving = set()
        resolving_key = (id(node), id(frame))
        if resolving_key in resolving:
            self._mark_atob_continuation_ambiguous()
            return _AtobPromiseProjection("unknown", identity=("cycle", id(node)))
        resolving.add(resolving_key)
        try:
            node_type = node.get("type")
            if node_type in {"ChainExpression", "ParenthesizedExpression"}:
                return self._atob_promise_projection(
                    node.get("expression"),
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            if node_type == "Identifier":
                name = node.get("name")
                binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
                if binding is None:
                    return None
                if binding.kind == "parameter":
                    projected = self._parameter_projection(binding, frame)
                    if projected is None:
                        return None
                    return self._atob_promise_projection(
                        projected.node,
                        projected.scope,
                        projected.frame,
                        depth=depth + 1,
                        resolving=resolving,
                    )
                current_value = self._exact_binding_value_before(binding, node, scope, frame)
                if current_value is None:
                    return None
                value_node, value_scope = current_value
                return self._atob_promise_projection(
                    value_node,
                    value_scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            if node_type == "NewExpression":
                callee = node.get("callee")
                arguments = node.get("arguments")
                if (
                    isinstance(callee, dict)
                    and callee.get("type") == "Identifier"
                    and callee.get("name") == "Promise"
                    and self._lookup_binding("Promise", scope) is None
                    and isinstance(arguments, list)
                    and len(arguments) == 1
                    and self._atob_empty_promise_executor(arguments[0])
                ):
                    return _AtobPromiseProjection("pending", identity=("pending", id(node)))
                return None
            if node_type != "CallExpression":
                return None
            callee = node.get("callee")
            arguments = node.get("arguments")
            if not isinstance(callee, dict) or not isinstance(arguments, list):
                return None
            promise_method = self._atob_intrinsic_promise_method(callee, scope)
            if promise_method is not None:
                projection = (
                    _ArgumentProjection(arguments[0], scope, frame)
                    if arguments and isinstance(arguments[0], dict)
                    else None
                )
                return _AtobPromiseProjection(
                    "fulfilled" if promise_method == "resolve" else "rejected",
                    projection,
                    ("Promise", promise_method, id(node)),
                )
            reaction_name = (
                self._resolved_member_name(callee, scope)
                if callee.get("type") == "MemberExpression"
                else None
            )
            if reaction_name in {"then", "catch", "finally"}:
                upstream = self._atob_promise_projection(
                    callee.get("object"),
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
                if upstream is None:
                    return None
                return self._atob_reaction_result_projection(
                    node,
                    scope,
                    frame,
                    reaction_name,
                    upstream,
                    depth=depth + 1,
                    resolving=resolving,
                )
            matching = self._matching_call_frame(node, frame)
            if matching is None:
                matching = self._provisional_atob_async_call_frame(node, scope, frame)
                if matching is None:
                    return None
            call_mode = self._function_scope_call_mode(matching.execution_scope)
            if call_mode == "async":
                completion = matching.async_completion
                if completion in {"normal", "return"}:
                    return _AtobPromiseProjection(
                        "fulfilled",
                        matching.async_completion_projection,
                        ("async", id(node), self.atob_frame_semantic_keys.get(id(matching), ())),
                    )
                if completion == "throw":
                    return _AtobPromiseProjection(
                        "rejected",
                        matching.async_completion_projection,
                        ("async", id(node), self.atob_frame_semantic_keys.get(id(matching), ())),
                    )
                if completion == "pending":
                    return _AtobPromiseProjection("pending", identity=("async", id(node)))
                if completion == "unknown":
                    return _AtobPromiseProjection("unknown", identity=("async", id(node)))
            return self._atob_async_iterator_promise_projection(
                node,
                scope,
                frame,
                depth=depth + 1,
            )
        finally:
            resolving.remove(resolving_key)

    def _provisional_atob_async_call_frame(
        self,
        node: dict[str, Any],
        scope: _Scope,
        caller_frame: _AtobInvocationFrame | None,
    ) -> _AtobInvocationFrame | None:
        invocation = self._resolve_callable_invocation(node, scope, caller_frame)
        if invocation is None:
            return None
        target, arguments = invocation
        target_scope = target.execution_scope
        if target_scope is None or self._function_scope_call_mode(target_scope) != "async":
            return None
        provisional_key = (
            id(node),
            id(target_scope),
            tuple(self._projection_identity(argument) for argument in arguments),
            (
                self.atob_frame_semantic_keys.get(id(caller_frame), ())
                if caller_frame is not None
                else ()
            ),
        )
        if provisional_key in self.atob_provisional_async_resolving:
            self._mark_atob_continuation_ambiguous()
            return None
        depth = 1 if caller_frame is None else caller_frame.depth + 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return None
        self.atob_provisional_async_resolving.add(provisional_key)
        try:
            provisional = _AtobInvocationFrame(
                target_scope,
                caller_frame,
                node,
                scope,
                depth,
                self._node_range(node),
                False,
                target.lexical_capture_frame,
                execution_region="async",
            )
            self._populate_frame_parameter_projections(provisional, arguments)
            execution = self._evaluate_atob_async_frame(provisional)
            provisional.execution_node_ids = frozenset(execution.execution_node_ids)
            provisional.async_completion = execution.completion
            provisional.async_completion_projection = execution.projection
            return provisional
        finally:
            self.atob_provisional_async_resolving.remove(provisional_key)

    @staticmethod
    def _atob_empty_promise_executor(node: Any) -> bool:
        if not isinstance(node, dict) or node.get("type") not in {
            "ArrowFunctionExpression",
            "FunctionExpression",
        }:
            return False
        body = node.get("body")
        return bool(
            isinstance(body, dict)
            and body.get("type") == "BlockStatement"
            and body.get("body") == []
        )

    def _atob_reaction_result_projection(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        reaction_name: str,
        upstream: _AtobPromiseProjection,
        *,
        depth: int,
        resolving: set[tuple[int, int]],
    ) -> _AtobPromiseProjection:
        if upstream.settlement in {"pending", "unknown"}:
            return _AtobPromiseProjection(
                upstream.settlement,
                upstream.projection,
                ("reaction", reaction_name, id(node), upstream.identity),
            )
        arguments = node.get("arguments")
        callback_index: int | None = None
        if reaction_name == "finally":
            callback_index = 0
        elif reaction_name == "then":
            callback_index = 0 if upstream.settlement == "fulfilled" else 1
        elif reaction_name == "catch" and upstream.settlement == "rejected":
            callback_index = 0
        callback = (
            arguments[callback_index]
            if isinstance(arguments, list)
            and callback_index is not None
            and callback_index < len(arguments)
            and isinstance(arguments[callback_index], dict)
            else None
        )
        if callback is None:
            return _AtobPromiseProjection(
                upstream.settlement,
                upstream.projection,
                ("passthrough", reaction_name, id(node), upstream.identity),
            )
        callback_frame = self._matching_call_frame(node, frame)
        if callback_frame is None:
            return _AtobPromiseProjection(
                "unknown",
                identity=("unresolved-reaction", reaction_name, id(node)),
            )
        if reaction_name == "finally":
            if self._callable_frame_definitely_abrupt(callback_frame):
                return _AtobPromiseProjection(
                    "rejected",
                    identity=("finally-throw", id(node)),
                )
            return _AtobPromiseProjection(
                upstream.settlement,
                upstream.projection,
                ("finally", id(node), upstream.identity),
            )
        returned = self._exact_callable_return_expression(callback_frame)
        if returned is None:
            function_node = self.function_scope_nodes.get(id(callback_frame.execution_scope))
            body = function_node.get("body") if isinstance(function_node, dict) else None
            if isinstance(body, dict) and body.get("type") == "BlockStatement":
                statements = body.get("body")
                if isinstance(statements, list) and any(
                    isinstance(statement, dict) and statement.get("type") == "ThrowStatement"
                    for statement in statements
                ):
                    return _AtobPromiseProjection("rejected", identity=("throw", id(node)))
            return _AtobPromiseProjection("fulfilled", identity=("undefined", id(node)))
        returned_scope = self.node_scopes.get(id(returned), callback_frame.execution_scope)
        adopted = self._atob_promise_projection(
            returned,
            returned_scope,
            callback_frame,
            depth=depth + 1,
            resolving=resolving,
        )
        if adopted is not None:
            return adopted
        return _AtobPromiseProjection(
            "fulfilled",
            _ArgumentProjection(returned, returned_scope, callback_frame),
            ("return", id(node), id(returned)),
        )

    def _atob_await_settlement(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame,
    ) -> _AtobPromiseProjection:
        argument = node.get("argument")
        projected = self._atob_promise_projection(argument, scope, frame)
        if projected is not None:
            return projected
        if isinstance(argument, dict) and argument.get("type") in {
            "ArrayExpression",
            "ArrowFunctionExpression",
            "ClassExpression",
            "FunctionExpression",
            "Literal",
            "ObjectExpression",
            "TemplateLiteral",
        }:
            return _AtobPromiseProjection(
                "fulfilled",
                _ArgumentProjection(argument, scope, frame),
                ("await-value", id(argument)),
            )
        self._mark_atob_continuation_ambiguous()
        return _AtobPromiseProjection("unknown", identity=("await-unknown", id(node)))

    def _mark_atob_executed_subtree(
        self,
        node: Any,
        execution_node_ids: set[int],
        *,
        depth: int = 0,
        root: bool = True,
    ) -> None:
        if not isinstance(node, dict):
            return
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return
        execution_node_ids.add(id(node))
        if not root and node.get("type") in {
            "ArrowFunctionExpression",
            "ClassDeclaration",
            "ClassExpression",
            "FunctionDeclaration",
            "FunctionExpression",
        }:
            return
        for value in node.values():
            if isinstance(value, dict):
                self._mark_atob_executed_subtree(
                    value,
                    execution_node_ids,
                    depth=depth + 1,
                    root=False,
                )
            elif isinstance(value, list):
                for item in value:
                    self._mark_atob_executed_subtree(
                        item,
                        execution_node_ids,
                        depth=depth + 1,
                        root=False,
                    )

    def _direct_atob_await_expression(self, node: Any) -> dict[str, Any] | None:
        current = node
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            if not isinstance(current, dict):
                return None
            if current.get("type") == "AwaitExpression":
                return current
            if current.get("type") in {"ChainExpression", "ParenthesizedExpression"}:
                current = current.get("expression")
                continue
            return None
        self.execution_graph_depth_cap_hit = True
        return None

    def _execute_atob_async_statement_list(
        self,
        statements: Any,
        frame: _AtobInvocationFrame,
        execution_node_ids: set[int],
    ) -> _AtobAsyncExecution:
        if not isinstance(statements, list):
            self.static_atob_origin_ambiguous = True
            return _AtobAsyncExecution("unknown", execution_node_ids=execution_node_ids)
        for statement in statements:
            outcome = self._execute_atob_async_statement(
                statement,
                frame,
                execution_node_ids,
            )
            if outcome.completion != "normal":
                return outcome
        return _AtobAsyncExecution("normal", execution_node_ids=execution_node_ids)

    def _execute_atob_async_statement(
        self,
        statement: Any,
        frame: _AtobInvocationFrame,
        execution_node_ids: set[int],
    ) -> _AtobAsyncExecution:
        if not isinstance(statement, dict):
            self.static_atob_origin_ambiguous = True
            return _AtobAsyncExecution("unknown", execution_node_ids=execution_node_ids)
        execution_node_ids.add(id(statement))
        statement_type = statement.get("type")
        if statement_type == "BlockStatement":
            return self._execute_atob_async_statement_list(
                statement.get("body"),
                frame,
                execution_node_ids,
            )
        if statement_type in {"EmptyStatement", "FunctionDeclaration"}:
            return _AtobAsyncExecution("normal", execution_node_ids=execution_node_ids)
        if statement_type == "TryStatement":
            block_outcome = self._execute_atob_async_statement(
                statement.get("block"),
                frame,
                execution_node_ids,
            )
            outcome = block_outcome
            handler = statement.get("handler")
            if block_outcome.completion == "throw" and isinstance(handler, dict):
                execution_node_ids.add(id(handler))
                param = handler.get("param")
                if isinstance(param, dict):
                    self._mark_atob_executed_subtree(param, execution_node_ids)
                outcome = self._execute_atob_async_statement(
                    handler.get("body"),
                    frame,
                    execution_node_ids,
                )
            if outcome.completion in {"pending", "unknown"}:
                return outcome
            finalizer = statement.get("finalizer")
            if isinstance(finalizer, dict):
                final_outcome = self._execute_atob_async_statement(
                    finalizer,
                    frame,
                    execution_node_ids,
                )
                if final_outcome.completion != "normal":
                    return final_outcome
            return outcome
        if statement_type == "IfStatement":
            test = statement.get("test")
            self._mark_atob_executed_subtree(test, execution_node_ids)
            scope = self.node_scopes.get(id(statement), frame.execution_scope)
            truthiness = self._static_truthiness(test, scope)
            branch = (
                statement.get("consequent")
                if truthiness is True
                else statement.get("alternate")
                if truthiness is False
                else None
            )
            if branch is None and truthiness is None:
                self._mark_atob_continuation_ambiguous()
                return _AtobAsyncExecution("unknown", execution_node_ids=execution_node_ids)
            if not isinstance(branch, dict):
                return _AtobAsyncExecution("normal", execution_node_ids=execution_node_ids)
            return self._execute_atob_async_statement(branch, frame, execution_node_ids)
        if statement_type == "VariableDeclaration":
            declarators = statement.get("declarations")
            if not isinstance(declarators, list):
                self.static_atob_origin_ambiguous = True
                return _AtobAsyncExecution("unknown", execution_node_ids=execution_node_ids)
            for declarator in declarators:
                if not isinstance(declarator, dict):
                    self.static_atob_origin_ambiguous = True
                    return _AtobAsyncExecution("unknown", execution_node_ids=execution_node_ids)
                execution_node_ids.add(id(declarator))
                target = declarator.get("id")
                if isinstance(target, dict):
                    self._mark_atob_executed_subtree(target, execution_node_ids)
                initializer = declarator.get("init")
                outcome = self._execute_atob_async_expression(
                    initializer,
                    frame,
                    execution_node_ids,
                )
                if outcome.completion != "normal":
                    return outcome
            return _AtobAsyncExecution("normal", execution_node_ids=execution_node_ids)
        if statement_type == "ExpressionStatement":
            return self._execute_atob_async_expression(
                statement.get("expression"),
                frame,
                execution_node_ids,
            )
        if statement_type in {"ReturnStatement", "ThrowStatement"}:
            argument = statement.get("argument")
            expression_outcome = self._execute_atob_async_expression(
                argument,
                frame,
                execution_node_ids,
            )
            if expression_outcome.completion != "normal":
                return expression_outcome
            projection = (
                _ArgumentProjection(
                    argument,
                    self.node_scopes.get(id(argument), frame.execution_scope),
                    frame,
                )
                if isinstance(argument, dict)
                else None
            )
            return _AtobAsyncExecution(
                "return" if statement_type == "ReturnStatement" else "throw",
                projection,
                execution_node_ids,
            )
        if self._subtree_contains_node_type(statement, "AwaitExpression"):
            self._mark_atob_continuation_ambiguous()
            return _AtobAsyncExecution("unknown", execution_node_ids=execution_node_ids)
        self._mark_atob_executed_subtree(statement, execution_node_ids)
        return _AtobAsyncExecution("normal", execution_node_ids=execution_node_ids)

    def _execute_atob_async_expression(
        self,
        expression: Any,
        frame: _AtobInvocationFrame,
        execution_node_ids: set[int],
    ) -> _AtobAsyncExecution:
        if not isinstance(expression, dict):
            return _AtobAsyncExecution("normal", execution_node_ids=execution_node_ids)
        await_expression = self._direct_atob_await_expression(expression)
        if await_expression is None:
            if self._subtree_contains_node_type(expression, "AwaitExpression"):
                self._mark_atob_continuation_ambiguous()
                return _AtobAsyncExecution("unknown", execution_node_ids=execution_node_ids)
            self._mark_atob_executed_subtree(expression, execution_node_ids)
            return _AtobAsyncExecution("normal", execution_node_ids=execution_node_ids)
        self._mark_atob_executed_subtree(await_expression, execution_node_ids)
        scope = self.node_scopes.get(id(await_expression), frame.execution_scope)
        settlement = self._atob_await_settlement(await_expression, scope, frame)
        charge_key = (
            "await",
            id(await_expression),
            id(frame.call_node),
            tuple(
                self._projection_identity(projection)
                for _binding_id, projection in sorted(frame.parameter_projections.items())
            ),
        )
        if charge_key not in self.atob_continuation_charged_keys:
            self.atob_continuation_charged_keys.add(charge_key)
            if not self._consume_atob_continuation_work():
                return _AtobAsyncExecution("unknown", execution_node_ids=execution_node_ids)
        if settlement.settlement == "fulfilled":
            completion: _AtobAsyncCompletion = "normal"
        elif settlement.settlement == "rejected":
            completion = "throw"
        elif settlement.settlement == "pending":
            completion = "pending"
        else:
            completion = "unknown"
        return _AtobAsyncExecution(
            completion,
            settlement.projection,
            execution_node_ids,
        )

    def _evaluate_atob_async_frame(
        self,
        frame: _AtobInvocationFrame,
    ) -> _AtobAsyncExecution:
        function_node = self.function_scope_nodes.get(id(frame.execution_scope))
        body = function_node.get("body") if isinstance(function_node, dict) else None
        execution_node_ids: set[int] = set(frame.parameter_execution_node_ids)
        if not isinstance(body, dict):
            self.static_atob_origin_ambiguous = True
            return _AtobAsyncExecution("unknown", execution_node_ids=execution_node_ids)
        execution_node_ids.add(id(body))
        if (
            isinstance(function_node, dict)
            and function_node.get("type") == "ArrowFunctionExpression"
            and body.get("type") != "BlockStatement"
        ):
            outcome = self._execute_atob_async_expression(
                body,
                frame,
                execution_node_ids,
            )
            if outcome.completion == "normal":
                return _AtobAsyncExecution(
                    "return",
                    _ArgumentProjection(body, frame.execution_scope, frame),
                    execution_node_ids,
                )
            return outcome
        if body.get("type") != "BlockStatement":
            self.static_atob_origin_ambiguous = True
            return _AtobAsyncExecution("unknown", execution_node_ids=execution_node_ids)
        return self._execute_atob_async_statement_list(
            body.get("body"),
            frame,
            execution_node_ids,
        )

    def _subtree_contains_node_type(self, node: Any, node_type: str) -> bool:
        if not isinstance(node, dict):
            return False
        pending: list[tuple[dict[str, Any], bool]] = [(node, True)]
        work = 0
        while pending:
            current, root = pending.pop()
            work += 1
            if work > _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
                return True
            if current.get("type") == node_type:
                return True
            if not root and current.get("type") in {
                "ArrowFunctionExpression",
                "ClassDeclaration",
                "ClassExpression",
                "FunctionDeclaration",
                "FunctionExpression",
            }:
                continue
            for value in current.values():
                if isinstance(value, dict):
                    pending.append((value, False))
                elif isinstance(value, list):
                    pending.extend((item, False) for item in value if isinstance(item, dict))
        return False

    def _atob_consumer_has_reachable_call(self, node: dict[str, Any]) -> bool:
        pending: list[Any] = [node]
        work = 0
        while pending:
            current = pending.pop()
            if not isinstance(current, dict):
                continue
            work += 1
            if work > _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
                return False
            if (
                current.get("type") in {"CallExpression", "NewExpression"}
                and id(current) in self.effect_reachable_node_ids
            ):
                return True
            for value in current.values():
                if isinstance(value, dict):
                    pending.append(value)
                elif isinstance(value, list):
                    pending.extend(value)
        return False

    def _resolve_atob_promise_reaction_invocation(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> tuple[
        bool,
        tuple[_ResolvedCallableTarget, list[_ArgumentProjection]] | None,
    ]:
        callee = node.get("callee")
        if not isinstance(callee, dict) or callee.get("type") != "MemberExpression":
            return False, None
        reaction_name = self._resolved_member_name(callee, scope)
        if reaction_name not in {"then", "catch", "finally"}:
            return False, None
        upstream = self._atob_promise_projection(callee.get("object"), scope, frame)
        if upstream is None:
            return False, None
        if upstream.settlement == "unknown":
            self._mark_atob_continuation_ambiguous()
            return True, None
        if upstream.settlement == "pending":
            return True, None
        arguments = node.get("arguments")
        callback_index: int | None = None
        if reaction_name == "finally":
            callback_index = 0
        elif reaction_name == "then":
            callback_index = 0 if upstream.settlement == "fulfilled" else 1
        elif reaction_name == "catch" and upstream.settlement == "rejected":
            callback_index = 0
        callback = (
            arguments[callback_index]
            if isinstance(arguments, list)
            and callback_index is not None
            and callback_index < len(arguments)
            and isinstance(arguments[callback_index], dict)
            else None
        )
        if callback is None:
            return True, None
        target = self._resolve_callable_target(
            callback,
            scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if target is None or target.execution_scope is None:
            return True, None
        supplied = (
            []
            if reaction_name == "finally" or upstream.projection is None
            else [upstream.projection]
        )
        transition_key = (
            "promise-reaction",
            id(node),
            self.atob_frame_semantic_keys.get(id(frame), ()) if frame is not None else (),
            upstream.identity,
            reaction_name,
            callback_index,
        )
        if transition_key not in self.atob_continuation_charged_keys:
            self.atob_continuation_charged_keys.add(transition_key)
            if not self._consume_atob_continuation_work():
                return True, None
        return True, (target, [*target.bound_arguments, *supplied])

    def _atob_async_iterator_promise_projection(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
    ) -> _AtobPromiseProjection | None:
        matching = self._matching_call_frame(node, frame)
        if (
            matching is None
            or self._function_scope_call_mode(matching.execution_scope) != "async_generator"
            or matching.execution_region != "continuation"
        ):
            return None
        result, rejected = self._atob_iterator_result_projection(matching)
        return _AtobPromiseProjection(
            "rejected" if rejected else "fulfilled",
            result,
            (
                "async-iterator",
                id(node),
                matching.continuation_operation,
                matching.continuation_transition_index,
            ),
        )

    def _atob_iterator_result_projection(
        self,
        frame: _AtobInvocationFrame,
    ) -> tuple[_ArgumentProjection, bool]:
        operation = frame.continuation_operation
        executed = frame.execution_node_ids or frozenset()
        if operation == "throw":
            return _ArgumentProjection(frame.call_node, frame.call_scope, frame.caller_frame), True
        abrupt_nodes = sorted(
            (
                node
                for node in self.nodes
                if id(node) in executed
                and node.get("type") in {"ReturnStatement", "ThrowStatement", "YieldExpression"}
                and self._nearest_function_scope(self.node_scopes.get(id(node), self.root_scope))
                is frame.execution_scope
            ),
            key=self._range_start,
        )
        value_projection: _ArgumentProjection | None = None
        rejected = False
        for abrupt in abrupt_nodes:
            abrupt_type = abrupt.get("type")
            if abrupt_type == "ThrowStatement":
                rejected = True
                break
            argument = (
                abrupt.get("argument")
                if abrupt_type in {"ReturnStatement", "YieldExpression"}
                else None
            )
            if isinstance(argument, dict):
                value_projection = _ArgumentProjection(
                    argument,
                    self.node_scopes.get(id(argument), frame.execution_scope),
                    frame,
                )
            if abrupt_type in {"ReturnStatement", "YieldExpression"}:
                break
        member_projections = (("value", value_projection),) if value_projection is not None else ()
        return (
            _ArgumentProjection(
                frame.call_node,
                frame.call_scope,
                frame.caller_frame,
                member_projections,
            ),
            rejected,
        )

    def _atob_projected_member_value(
        self,
        node: Any,
        member_name: str,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int = 0,
        resolving: set[int] | None = None,
    ) -> _ArgumentProjection | None:
        if not isinstance(node, dict):
            return None
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return None
        if resolving is None:
            resolving = set()
        node_type = node.get("type")
        if node_type in {"ChainExpression", "ParenthesizedExpression"}:
            return self._atob_projected_member_value(
                node.get("expression"),
                member_name,
                scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "Identifier":
            name = node.get("name")
            binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
            if binding is None or id(binding) in resolving:
                return None
            if binding.kind == "parameter":
                projection = self._parameter_projection(binding, frame)
                if projection is None:
                    return None
                direct = self._atob_projection_member(projection, member_name)
                if direct is not None:
                    return direct
                resolving.add(id(binding))
                try:
                    return self._atob_projected_member_value(
                        projection.node,
                        member_name,
                        projection.scope,
                        projection.frame,
                        depth=depth + 1,
                        resolving=resolving,
                    )
                finally:
                    resolving.remove(id(binding))
            current_value = self._exact_binding_value_before(binding, node, scope, frame)
            if current_value is None:
                return None
            value_node, value_scope = current_value
            resolving.add(id(binding))
            try:
                return self._atob_projected_member_value(
                    value_node,
                    member_name,
                    value_scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            finally:
                resolving.remove(id(binding))
        if node_type == "CallExpression":
            matching = self._matching_call_frame(node, frame)
            if matching is None or matching.execution_region != "continuation":
                return None
            result, rejected = self._atob_iterator_result_projection(matching)
            return None if rejected else self._atob_projection_member(result, member_name)
        return None

    def _atob_generator_is_exactly_drainable(self, execution_scope: _Scope) -> bool:
        for node in self.nodes:
            if (
                self._nearest_function_scope(self.node_scopes.get(id(node), self.root_scope))
                is not execution_scope
            ):
                continue
            if node.get("type") in {
                "AwaitExpression",
                "ConditionalExpression",
                "DoWhileStatement",
                "ForInStatement",
                "ForOfStatement",
                "ForStatement",
                "IfStatement",
                "LogicalExpression",
                "SwitchStatement",
                "TryStatement",
                "WhileStatement",
                "WithStatement",
            }:
                return False
            if node.get("type") == "YieldExpression" and node.get("delegate", False):
                return False
        return True

    def _atob_generator_is_exactly_cursorable(self, execution_scope: _Scope) -> bool:
        for node in self.nodes:
            if (
                self._nearest_function_scope(self.node_scopes.get(id(node), self.root_scope))
                is not execution_scope
            ):
                continue
            node_type = node.get("type")
            if node_type in {
                "AwaitExpression",
                "ConditionalExpression",
                "DoWhileStatement",
                "ForInStatement",
                "ForOfStatement",
                "ForStatement",
                "IfStatement",
                "LogicalExpression",
                "SwitchStatement",
                "WhileStatement",
                "WithStatement",
            }:
                return False
            if node_type == "TryStatement" and (
                node.get("handler") is not None or not isinstance(node.get("finalizer"), dict)
            ):
                return False
            if node_type == "YieldExpression" and node.get("delegate", False):
                return False
        return True

    def _atob_generator_drain_transition_count(self, execution_scope: _Scope) -> int:
        return 1 + sum(
            1
            for node in self.nodes
            if node.get("type") == "YieldExpression"
            and self._nearest_function_scope(self.node_scopes.get(id(node), self.root_scope))
            is execution_scope
        )

    def _resolve_atob_iterator_projection(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int = 0,
        resolving: set[int] | None = None,
    ) -> (
        tuple[
            _Scope,
            dict[str, Any],
            tuple[_ArgumentProjection, ...],
            tuple[Any, ...],
            bool,
        ]
        | None
    ):
        """Resolve an exact generator-call result without executing its body."""
        if not isinstance(node, dict):
            return None
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return None
        if resolving is None:
            resolving = set()
        node_type = node.get("type")
        if node_type in {"ChainExpression", "ParenthesizedExpression"}:
            return self._resolve_atob_iterator_projection(
                node.get("expression"),
                scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            if not isinstance(expressions, list) or not expressions:
                return None
            return self._resolve_atob_iterator_projection(
                expressions[-1],
                scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "Identifier":
            name = node.get("name")
            binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
            if binding is None or binding.kind not in {"const", "let", "var"}:
                return None
            current_value = self._exact_binding_value_before(binding, node, scope, frame)
            if current_value is None or id(binding) in resolving:
                return None
            value_node, value_scope = current_value
            resolving.add(id(binding))
            try:
                return self._resolve_atob_iterator_projection(
                    value_node,
                    value_scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            finally:
                resolving.remove(id(binding))
        if node_type != "CallExpression":
            return None
        invocation = self._resolve_callable_invocation(node, scope, frame)
        if invocation is None:
            return None
        target, arguments = invocation
        target_scope = target.execution_scope
        call_mode = self._function_scope_call_mode(target_scope)
        if target_scope is None or call_mode not in {"generator", "async_generator"}:
            return None
        creation_execution_scope = self._nearest_function_scope(scope)
        creation_frame = (
            None
            if creation_execution_scope is self.root_scope
            else self._matching_frame_graph(creation_execution_scope, frame)
        )
        if creation_execution_scope is self.root_scope:
            creation_context: tuple[Any, ...] = ()
        elif creation_frame is None:
            creation_context = ("unrooted", id(creation_execution_scope))
        else:
            creation_context = self.atob_frame_semantic_keys.get(
                id(creation_frame),
                (
                    id(creation_frame.call_node),
                    tuple(
                        self._projection_identity(projection)
                        for _binding_id, projection in sorted(
                            creation_frame.parameter_projections.items()
                        )
                    ),
                ),
            )
        identity = (
            id(node),
            id(target_scope),
            tuple(self._projection_identity(argument) for argument in arguments),
            creation_context,
        )
        return (
            target_scope,
            node,
            tuple(arguments),
            identity,
            call_mode == "async_generator",
        )

    def _atob_continuation_execution_node_ids(
        self,
        transition: _AtobContinuationTransition,
    ) -> frozenset[int]:
        """Return the exact lexical segment reached by one ordinary ``next`` transition."""
        function_node = self.function_scope_nodes.get(id(transition.target_scope))
        body = function_node.get("body") if isinstance(function_node, dict) else None
        if not isinstance(body, dict):
            return frozenset()
        body_start, body_end = self._node_range(body)
        yields = sorted(
            (
                node
                for node in self.nodes
                if node.get("type") == "YieldExpression"
                and self._nearest_function_scope(self.node_scopes.get(id(node), self.root_scope))
                is transition.target_scope
            ),
            key=lambda node: self._node_range(node),
        )
        if transition.operation == "drain":
            return frozenset(
                id(node)
                for node in self.nodes
                if self._nearest_function_scope(self.node_scopes.get(id(node), self.root_scope))
                is transition.target_scope
                and body_start <= self._range_start(node) < body_end
            )
        if transition.operation in {"return", "throw"}:
            prior_yield_index = transition.transition_index - 1
            if prior_yield_index < 0 or prior_yield_index >= len(yields):
                return frozenset()
            execution_ids: set[int] = set()
            current: dict[str, Any] = yields[prior_yield_index]
            for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
                parent = self.parents.get(id(current))
                if not isinstance(parent, dict) or parent is function_node:
                    break
                if parent.get("type") == "TryStatement":
                    finalizer = parent.get("finalizer")
                    if isinstance(finalizer, dict):
                        self._mark_atob_executed_subtree(finalizer, execution_ids)
                current = parent
            else:
                self.execution_graph_depth_cap_hit = True
            return frozenset(execution_ids)
        segment_start = (
            self._node_range(yields[transition.transition_index - 1])[1]
            if transition.transition_index > 0 and transition.transition_index - 1 < len(yields)
            else body_start
        )
        segment_end = (
            self._node_range(yields[transition.transition_index])[1]
            if transition.transition_index < len(yields)
            else body_end
        )
        return frozenset(
            id(node)
            for node in self.nodes
            if self._nearest_function_scope(self.node_scopes.get(id(node), self.root_scope))
            is transition.target_scope
            and segment_start <= self._range_start(node) < segment_end
        )

    def _resolve_class_node(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> dict[str, Any] | None:
        if not isinstance(node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None
        node_type = node.get("type")
        if node_type in {"ClassDeclaration", "ClassExpression"}:
            return node
        if node_type == "SequenceExpression":
            expressions = node.get("expressions", [])
            if not isinstance(expressions, list) or not expressions:
                return None
            return self._resolve_class_node(
                expressions[-1],
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type != "Identifier":
            return None
        name = node.get("name")
        if not isinstance(name, str):
            return None
        binding = self._lookup_binding(name, scope)
        if binding is None or binding.mutable:
            return None
        if binding.class_node is not None:
            if binding.declaration_start >= self._range_start(
                node
            ) or self._binding_has_prior_write(binding, node, scope):
                return None
            return binding.class_node
        if (
            binding.kind not in {"const", "let", "var"}
            or not self._binding_is_stable_at(binding, node, scope)
            or id(binding) in resolving
        ):
            return None
        resolving.add(id(binding))
        try:
            return self._resolve_class_node(
                binding.init,
                binding.scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    def _resolve_instance_class(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> dict[str, Any] | None:
        if not isinstance(node, dict):
            return None
        if node.get("type") == "NewExpression":
            return self._resolve_class_node(
                node.get("callee"),
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node.get("type") != "Identifier":
            return None
        name = node.get("name")
        if not isinstance(name, str):
            return None
        binding = self._lookup_binding(name, scope)
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or not self._binding_is_stable_at(binding, node, scope)
            or id(binding) in resolving
        ):
            return None
        resolving.add(id(binding))
        try:
            return self._resolve_instance_class(
                binding.init,
                binding.scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    def _resolve_object_method_function(
        self,
        owner: Any,
        member_name: str | None,
        scope: _Scope,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
        authority_use: dict[str, Any] | None = None,
        authority_scope: _Scope | None = None,
        frame: _AtobInvocationFrame | None = None,
    ) -> _Scope | None:
        if not isinstance(owner, dict) or member_name is None:
            return None
        if authority_use is None:
            authority_use = owner
        if authority_scope is None:
            authority_scope = scope
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if owner.get("type") == "ObjectExpression":
            properties = owner.get("properties", [])
            if not isinstance(properties, list) or any(
                not isinstance(prop, dict) or prop.get("type") != "Property" for prop in properties
            ):
                return None
            resolved_properties: list[tuple[dict[str, Any], str]] = []
            for prop in properties:
                property_name = self._resolved_object_property_name(
                    prop,
                    scope,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
                if property_name is None:
                    return None
                resolved_properties.append((prop, property_name))
            for prop, property_name in reversed(resolved_properties):
                if property_name == member_name:
                    if prop.get("kind", "init") not in {"init", "method"}:
                        return None
                    return self._resolve_invoked_function(
                        prop.get("value"),
                        scope,
                        depth=depth + 1,
                        budget=budget,
                        resolving=resolving,
                    )
            return None
        instance_class = self._resolve_instance_class(
            owner,
            scope,
            depth=depth + 1,
            budget=budget,
            resolving=resolving,
        )
        if instance_class is not None:
            return self.class_instance_method_scopes.get(
                id(instance_class),
                {},
            ).get(member_name)
        static_class = self._resolve_class_node(
            owner,
            scope,
            depth=depth + 1,
            budget=budget,
            resolving=resolving,
        )
        if static_class is not None:
            return self.class_static_method_scopes.get(
                id(static_class),
                {},
            ).get(member_name)
        if owner.get("type") != "Identifier":
            return None
        name = owner.get("name")
        if not isinstance(name, str):
            return None
        binding = self._lookup_binding(name, scope)
        exact_member_value = (
            self._exact_member_value_before(
                binding,
                member_name,
                authority_use,
                authority_scope,
                frame,
            )
            if binding is not None
            else None
        )
        if exact_member_value is not None:
            value_node, value_scope = exact_member_value
            return self._resolve_invoked_function(
                value_node,
                value_scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or not self._binding_is_stable_at(
                binding,
                authority_use,
                authority_scope,
            )
            or id(binding) in resolving
            or not self._object_owner_binding_unescaped_before(
                binding,
                authority_use,
                authority_scope,
                member_name,
                frame,
            )
        ):
            return None
        resolving.add(id(binding))
        try:
            return self._resolve_object_method_function(
                binding.init,
                member_name,
                binding.scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                authority_use=authority_use,
                authority_scope=authority_scope,
                frame=frame,
            )
        finally:
            resolving.remove(id(binding))

    def _exact_member_value_before(
        self,
        binding: _Binding | None,
        member_name: str,
        use_node: dict[str, Any],
        use_scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> tuple[dict[str, Any], _Scope] | None:
        """Resolve the last exact direct member assignment for one object occurrence."""
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or binding.declaration_start >= self._range_start(use_node)
            or self._binding_has_prior_write_frame(binding, use_node, use_scope, frame)
        ):
            return None
        execution_scope = self._nearest_function_scope(use_scope)
        cutoff = self._effect_position(use_node, at_end=False)
        candidates: list[tuple[_EffectPosition, dict[str, Any], _Scope]] = []
        self._ensure_direct_member_write_index()
        assert self.direct_member_write_index is not None
        for candidate in self.direct_member_write_index.get((id(binding), member_name), ()):
            candidate_type = candidate.get("type")
            member: Any = None
            if candidate_type == "AssignmentExpression":
                member = candidate.get("left")
            elif candidate_type == "UpdateExpression":
                member = candidate.get("argument")
            elif candidate_type == "UnaryExpression" and candidate.get("operator") == "delete":
                member = candidate.get("argument")
            if not isinstance(member, dict) or member.get("type") != "MemberExpression":
                continue
            candidate_scope = self.node_scopes.get(id(candidate), self.root_scope)
            if self._nearest_function_scope(
                candidate_scope
            ) is not execution_scope or not self._frame_executes_node(frame, candidate):
                continue
            position = self._effect_position(candidate, at_end=True)
            if position >= cutoff:
                continue
            if not self._effect_is_linear_in_execution_scope(candidate, execution_scope):
                return None
            value = candidate.get("right")
            if (
                candidate_type != "AssignmentExpression"
                or candidate.get("operator") != "="
                or not isinstance(value, dict)
            ):
                return None
            candidates.append((position, value, candidate_scope))
        if not candidates:
            return None
        _position, value, value_scope = max(candidates, key=lambda item: item[0])
        return value, value_scope

    def _ensure_direct_member_write_index(self) -> None:
        if self.direct_member_write_index is not None:
            return
        indexed: dict[tuple[int, str], list[dict[str, Any]]] = {}
        for candidate in self.nodes:
            candidate_type = candidate.get("type")
            member: Any = None
            if candidate_type == "AssignmentExpression":
                member = candidate.get("left")
            elif candidate_type == "UpdateExpression":
                member = candidate.get("argument")
            elif candidate_type == "UnaryExpression" and candidate.get("operator") == "delete":
                member = candidate.get("argument")
            if not isinstance(member, dict) or member.get("type") != "MemberExpression":
                continue
            owner = member.get("object")
            owner_name = owner.get("name") if isinstance(owner, dict) else None
            member_name = self._member_name(member)
            candidate_scope = self.node_scopes.get(id(candidate), self.root_scope)
            binding = (
                self._lookup_binding(owner_name, candidate_scope)
                if isinstance(owner_name, str)
                else None
            )
            if binding is None or member_name is None:
                continue
            indexed.setdefault((id(binding), member_name), []).append(candidate)
        self.direct_member_write_index = {
            key: tuple(sorted(nodes, key=lambda node: self._effect_position(node, at_end=True)))
            for key, nodes in indexed.items()
        }

    def _resolved_object_property_name(
        self,
        prop: dict[str, Any],
        scope: _Scope,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> str | None:
        if not prop.get("computed"):
            return _static_property_name(prop)
        return self._resolve_side_effect_free_property_key(
            prop.get("key"),
            scope,
            depth=depth,
            budget=budget,
            resolving=resolving,
        )

    def _resolve_side_effect_free_property_key(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> str | None:
        if not isinstance(node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None
        if node.get("type") == "Literal":
            value = node.get("value")
            return value if isinstance(value, str) else None
        if node.get("type") != "Identifier":
            return None
        name = node.get("name")
        if not isinstance(name, str):
            return None
        binding = self._lookup_binding(name, scope)
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or not isinstance(binding.init, dict)
            or not self._binding_is_stable_at(binding, node, scope)
            or id(binding) in resolving
        ):
            return None
        resolving.add(id(binding))
        try:
            return self._resolve_side_effect_free_property_key(
                binding.init,
                binding.scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    def _object_owner_binding_unescaped_before(
        self,
        binding: _Binding,
        use_node: dict[str, Any],
        scope: _Scope,
        member_name: str,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        if self.collecting_potential_invocations:
            return True
        use_start = self._range_start(use_node)
        self._ensure_object_owner_reference_index()
        assert self.object_owner_alias_edges is not None

        pending = [(binding, binding.declaration_start, use_start)]
        seen: set[int] = set()
        while pending:
            current, identity_start, identity_end = pending.pop()
            current_id = id(current)
            if current_id in seen:
                continue
            if len(seen) >= _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
                return False
            seen.add(current_id)
            unsafe_nodes = self._object_owner_unsafe_nodes_for(
                current,
                member_name,
                scope,
            )
            for unsafe_node in unsafe_nodes:
                unsafe_start = self._range_start(unsafe_node)
                unsafe_scope = self.node_scopes.get(id(unsafe_node), scope)
                if (
                    self._nearest_function_scope(unsafe_scope)
                    is self._nearest_function_scope(scope)
                    and not identity_start <= unsafe_start < identity_end
                ):
                    continue
                if self._effect_nodes_occur_before(
                    (unsafe_node,),
                    use_node,
                    scope,
                    frame,
                ):
                    return False
            for alias_start, alias_binding in self.object_owner_alias_edges.get(
                current_id,
                (),
            ):
                if alias_start >= identity_end:
                    continue
                pending.append(
                    (
                        alias_binding,
                        alias_start,
                        self._object_alias_identity_end(
                            alias_binding,
                            alias_start,
                            identity_end,
                        ),
                    )
                )
        return True

    def _object_alias_identity_end(
        self,
        binding: _Binding,
        identity_start: int,
        outer_end: int,
    ) -> int:
        positions = self.object_owner_identity_end_positions.get(id(binding))
        if positions is None:
            assert self.object_owner_identifier_uses is not None
            positions = tuple(
                sorted(
                    self._range_start(candidate)
                    for candidate in self.object_owner_identifier_uses.get(
                        id(binding),
                        (),
                    )
                    if self._identifier_reassigns_binding(candidate)
                )
            )
            self.object_owner_identity_end_positions[id(binding)] = positions
        index = bisect_left(positions, identity_start)
        if index < len(positions):
            return min(outer_end, positions[index])
        return outer_end

    def _identifier_reassigns_binding(self, candidate: dict[str, Any]) -> bool:
        parent = self.parents.get(id(candidate))
        if self._identifier_is_identity_self_assignment(candidate, parent):
            return False
        return bool(
            isinstance(parent, dict)
            and (
                parent.get("type") == "AssignmentExpression"
                and parent.get("left") is candidate
                or parent.get("type") == "UpdateExpression"
                and parent.get("argument") is candidate
                or parent.get("type") in {"ForInStatement", "ForOfStatement"}
                and parent.get("left") is candidate
            )
        )

    def _identifier_is_identity_self_assignment(
        self,
        candidate: dict[str, Any],
        parent: dict[str, Any] | None = None,
    ) -> bool:
        if parent is None:
            parent = self.parents.get(id(candidate))
        if (
            not isinstance(parent, dict)
            or parent.get("type") != "AssignmentExpression"
            or parent.get("operator") != "="
        ):
            return False
        left = parent.get("left")
        right = parent.get("right")
        if (
            not isinstance(left, dict)
            or left.get("type") != "Identifier"
            or not isinstance(right, dict)
            or right.get("type") != "Identifier"
        ):
            return False
        left_scope = self.node_scopes.get(id(left), self.root_scope)
        right_scope = self.node_scopes.get(id(right), self.root_scope)
        left_name = left.get("name")
        right_name = right.get("name")
        return bool(
            isinstance(left_name, str)
            and isinstance(right_name, str)
            and self._lookup_binding(left_name, left_scope)
            is self._lookup_binding(right_name, right_scope)
        )

    def _ensure_object_owner_reference_index(self) -> None:
        if self.object_owner_identifier_uses is not None:
            return
        uses: dict[int, list[dict[str, Any]]] = {}
        alias_edges: dict[int, list[tuple[int, _Binding]]] = {}
        for candidate in self.nodes:
            if candidate.get("type") != "Identifier":
                continue
            name = candidate.get("name")
            candidate_scope = self.node_scopes.get(id(candidate), self.root_scope)
            binding = self._lookup_binding(name, candidate_scope) if isinstance(name, str) else None
            if binding is None:
                continue
            uses.setdefault(id(binding), []).append(candidate)
            parent = self.parents.get(id(candidate))
            alias_identifier = (
                parent.get("id")
                if isinstance(parent, dict)
                and parent.get("type") == "VariableDeclarator"
                and parent.get("init") is candidate
                else None
            )
            if (
                not isinstance(alias_identifier, dict)
                or alias_identifier.get("type") != "Identifier"
            ):
                continue
            alias_name = alias_identifier.get("name")
            alias_scope = self.node_scopes.get(id(alias_identifier), candidate_scope)
            alias_binding = (
                self._lookup_binding(alias_name, alias_scope)
                if isinstance(alias_name, str)
                else None
            )
            if alias_binding is not None and alias_binding.init is candidate:
                alias_edges.setdefault(id(binding), []).append(
                    (self._range_start(candidate), alias_binding)
                )
        self.object_owner_identifier_uses = {
            binding_id: tuple(sorted(nodes, key=self._range_start))
            for binding_id, nodes in uses.items()
        }
        self.object_owner_alias_edges = {
            binding_id: tuple(sorted(edges, key=lambda edge: edge[0]))
            for binding_id, edges in alias_edges.items()
        }

    def _object_owner_unsafe_nodes_for(
        self,
        binding: _Binding,
        member_name: str,
        fallback_scope: _Scope,
    ) -> tuple[dict[str, Any], ...]:
        key = (id(binding), member_name)
        cached = self.object_owner_unsafe_nodes.get(key)
        if cached is not None:
            return cached
        assert self.object_owner_identifier_uses is not None
        unsafe: list[dict[str, Any]] = []
        for candidate in self.object_owner_identifier_uses.get(id(binding), ()):
            if id(candidate) not in self.effect_reachable_node_ids:
                continue
            parent = self.parents.get(id(candidate))
            if (
                isinstance(parent, dict)
                and parent.get("type") == "VariableDeclarator"
                and parent.get("id") is candidate
            ):
                continue
            if (
                isinstance(parent, dict)
                and parent.get("type") == "VariableDeclarator"
                and parent.get("init") is candidate
                and isinstance(parent.get("id"), dict)
                and parent["id"].get("type") == "Identifier"
            ):
                continue
            if self._identifier_is_identity_self_assignment(candidate, parent):
                continue
            candidate_scope = self.node_scopes.get(id(candidate), fallback_scope)
            if (
                isinstance(parent, dict)
                and parent.get("type") == "MemberExpression"
                and parent.get("object") is candidate
            ):
                resolved_name = self._resolved_member_name(parent, candidate_scope)
                if resolved_name is None:
                    unsafe.append(candidate)
                    continue
                if self._member_is_directly_invoked(parent):
                    unsafe.append(candidate)
                    continue
                if not self._member_is_mutation_target(parent):
                    continue
                if (
                    member_name != "*"
                    and resolved_name != member_name
                    and self._member_is_exact_assignment_target(parent)
                ):
                    continue
                unsafe.append(candidate)
                continue
            if isinstance(parent, dict) and (
                parent.get("type") == "ExpressionStatement"
                or (parent.get("type") == "UnaryExpression" and parent.get("operator") == "void")
            ):
                continue
            if self._identifier_reassigns_binding(candidate):
                continue
            unsafe.append(candidate)
        result = tuple(sorted(unsafe, key=self._range_start))
        self.object_owner_unsafe_nodes[key] = result
        return result

    def _member_is_mutation_target(self, member: dict[str, Any]) -> bool:
        current = member
        transparent_expressions = {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict):
                return False
            parent_type = parent.get("type")
            if parent_type == "AssignmentExpression" and parent.get("left") is current:
                return True
            if parent_type == "UpdateExpression" and parent.get("argument") is current:
                return True
            if (
                parent_type == "UnaryExpression"
                and parent.get("operator") == "delete"
                and parent.get("argument") is current
            ):
                return True
            if (
                parent_type in {"ForInStatement", "ForOfStatement"}
                and parent.get("left") is current
            ):
                return True
            if parent_type in transparent_expressions and parent.get("expression") is current:
                current = parent
                continue
            if parent_type == "AssignmentPattern" and parent.get("left") is current:
                current = parent
                continue
            if parent_type == "RestElement" and parent.get("argument") is current:
                current = parent
                continue
            if parent_type == "ArrayPattern":
                elements = parent.get("elements")
                if not isinstance(elements, list):
                    return True
                if any(element is current for element in elements):
                    current = parent
                    continue
                return True
            if parent_type == "Property" and parent.get("value") is current:
                container = self.parents.get(id(parent))
                if not isinstance(container, dict) or container.get("type") != "ObjectPattern":
                    return False
                current = parent
                continue
            if parent_type == "ObjectPattern":
                properties = parent.get("properties")
                if not isinstance(properties, list):
                    return True
                if any(prop is current for prop in properties):
                    current = parent
                    continue
                return True
            return False
        self.execution_graph_depth_cap_hit = True
        return True

    def _effect_nodes_occur_before(
        self,
        nodes: tuple[dict[str, Any], ...],
        use_node: dict[str, Any],
        use_scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        direct_positions: dict[int, list[_EffectPosition]] = {}
        effectful_scope_ids: set[int] = set()
        for node in nodes:
            if id(node) not in self.effect_reachable_node_ids:
                continue
            node_scope = self.node_scopes.get(id(node), self.root_scope)
            execution_scope = self._nearest_function_scope(node_scope)
            matching = (
                None
                if execution_scope is self.root_scope
                else self._matching_frame_graph(execution_scope, frame)
            )
            if matching is not None and not self._frame_executes_node(matching, node):
                continue
            effectful_scope_ids.add(id(execution_scope))
            direct_positions.setdefault(id(execution_scope), []).append(
                self._effect_position(node, at_end=True)
            )
        if not effectful_scope_ids:
            return False

        invocation_positions: dict[int, list[_EffectPosition]] = {}
        pending_scope_ids = deque(effectful_scope_ids)
        expanded_scope_ids: set[int] = set()
        while pending_scope_ids:
            target_scope_id = pending_scope_ids.popleft()
            if target_scope_id in expanded_scope_ids:
                continue
            expanded_scope_ids.add(target_scope_id)
            for caller_scope, position in self.atob_incoming_invocations.get(
                target_scope_id,
                (),
            ):
                caller_id = id(caller_scope)
                invocation_positions.setdefault(caller_id, []).append(position)
                if caller_id not in effectful_scope_ids:
                    effectful_scope_ids.add(caller_id)
                    pending_scope_ids.append(caller_id)

        execution_scope = self._nearest_function_scope(use_scope)
        cutoff = self._effect_position(use_node, at_end=False)
        current_frame = frame
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            scope_id = id(execution_scope)
            if any(position < cutoff for position in direct_positions.get(scope_id, ())):
                return True
            if any(position < cutoff for position in invocation_positions.get(scope_id, ())):
                return True
            matching = self._matching_execution_frame(execution_scope, current_frame)
            if matching is None:
                return False
            execution_scope = self._nearest_function_scope(matching.call_scope)
            cutoff = self._effect_position(matching.call_node, at_end=True)
            current_frame = matching.caller_frame
        self.execution_graph_depth_cap_hit = True
        return True

    def _member_is_exact_assignment_target(self, member: dict[str, Any]) -> bool:
        parent = self.parents.get(id(member))
        return bool(
            isinstance(parent, dict)
            and parent.get("type") == "AssignmentExpression"
            and parent.get("left") is member
            and parent.get("operator") == "="
        )

    def _member_is_directly_invoked(self, member: dict[str, Any]) -> bool:
        current = member
        transparent_expressions = {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if (
                isinstance(parent, dict)
                and parent.get("type") in transparent_expressions
                and parent.get("expression") is current
            ):
                current = parent
                continue
            return bool(
                isinstance(parent, dict)
                and (
                    parent.get("type") in {"CallExpression", "NewExpression"}
                    and parent.get("callee") is current
                    or parent.get("type") == "TaggedTemplateExpression"
                    and parent.get("tag") is current
                )
            )
        self.execution_graph_depth_cap_hit = True
        return True

    def _collect_atob_invocations(self) -> None:
        invocations: list[tuple[_Scope, _EffectPosition, _Scope]] = []
        targets_by_call: dict[int, tuple[dict[str, Any], _Scope]] = {}
        seen: set[tuple[int, _EffectPosition, int]] = set()
        self.collecting_potential_invocations = True
        for node in self.nodes:
            if id(node) not in self.effect_reachable_node_ids:
                continue
            if node.get("type") not in {"CallExpression", "NewExpression"}:
                continue
            scope = self.node_scopes.get(id(node), self.root_scope)
            if node.get("type") == "NewExpression":
                invocation = self._resolve_constructable_invocation(
                    node,
                    scope,
                    None,
                )
                target_scope = invocation[0].execution_scope if invocation is not None else None
            else:
                target_scope = self._resolve_invoked_function(
                    node.get("callee"),
                    scope,
                    depth=0,
                    budget=[0],
                    resolving=set(),
                )
            if target_scope is None:
                continue
            targets_by_call[id(node)] = (node, target_scope)
            caller_scope = self._nearest_function_scope(scope)
            position = self._effect_position(node, at_end=True)
            key = (id(caller_scope), position, id(target_scope))
            if key in seen:
                continue
            seen.add(key)
            invocations.append((caller_scope, position, target_scope))
        self.collecting_potential_invocations = False
        self.atob_invocations = sorted(
            invocations,
            key=lambda item: (item[1], id(item[0]), id(item[2])),
        )
        self.atob_invocation_targets_by_call = targets_by_call
        incoming: dict[int, list[tuple[_Scope, _EffectPosition]]] = {}
        for caller_scope, position, target_scope in self.atob_invocations:
            incoming.setdefault(id(target_scope), []).append((caller_scope, position))
        self.atob_incoming_invocations = {
            scope_id: tuple(sorted(entries, key=lambda item: item[1]))
            for scope_id, entries in incoming.items()
        }

        mutating_scope_ids = {
            id(mutation_scope) for mutation_scope, _position in self.atob_mutations
        }
        reverse_calls: dict[int, set[_Scope]] = {}
        for caller_scope, _position, target_scope in self.atob_invocations:
            reverse_calls.setdefault(id(target_scope), set()).add(caller_scope)
        pending = list(mutating_scope_ids)
        while pending:
            target_id = pending.pop()
            for caller_scope in reverse_calls.get(target_id, ()):
                caller_id = id(caller_scope)
                if caller_id in mutating_scope_ids:
                    continue
                mutating_scope_ids.add(caller_id)
                pending.append(caller_id)
        self.atob_mutating_scope_ids = mutating_scope_ids
        invoked_positions: dict[int, list[_EffectPosition]] = {}
        for caller_scope, position, target_scope in self.atob_invocations:
            if id(target_scope) not in mutating_scope_ids:
                continue
            invoked_positions.setdefault(id(caller_scope), []).append(position)
        self.atob_invoked_mutation_positions = {
            scope_id: tuple(sorted(positions)) for scope_id, positions in invoked_positions.items()
        }

    def _collect_atob_state_events(self) -> None:
        """Index exact direct and invoked effects that can change global ``atob`` state."""
        mutating_calls = {
            call_id
            for call_id, frames in self.rooted_atob_frames_by_call.items()
            if any(id(frame.execution_scope) in self.atob_mutating_scope_ids for frame in frames)
        }
        events: dict[int, list[dict[str, Any]]] = {}
        for node in self.nodes:
            if id(node) not in self.effect_reachable_node_ids:
                continue
            scope = self.node_scopes.get(id(node), self.root_scope)
            node_type = node.get("type")
            direct_effect = bool(
                node_type == "AssignmentExpression"
                and self._is_global_atob_target(node.get("left"), scope)
                or node_type == "UpdateExpression"
                and self._is_global_atob_target(node.get("argument"), scope)
                or node_type == "UnaryExpression"
                and node.get("operator") == "delete"
                and self._is_global_atob_target(node.get("argument"), scope)
                or node_type == "CallExpression"
                and self._call_mutates_global_atob(node, scope)
            )
            if not direct_effect and id(node) not in mutating_calls:
                continue
            execution_scope = self._nearest_function_scope(scope)
            events.setdefault(id(execution_scope), []).append(node)
        self.atob_state_event_nodes_by_scope = {
            scope_id: tuple(
                sorted(
                    nodes,
                    key=lambda node: self._effect_position(node, at_end=True),
                )
            )
            for scope_id, nodes in events.items()
        }

    def _atob_state_ledger_fingerprint(
        self,
    ) -> tuple[tuple[int, tuple[tuple[int, _EffectPosition], ...]], ...]:
        return tuple(
            (
                scope_id,
                tuple((id(node), self._effect_position(node, at_end=True)) for node in nodes),
            )
            for scope_id, nodes in sorted(self.atob_state_event_nodes_by_scope.items())
        )

    def _reset_static_atob_transient_query_state(
        self,
        *,
        preserve_binding_state_cache: bool = False,
    ) -> None:
        self.atob_state_query_cache.clear()
        if not preserve_binding_state_cache:
            self.static_atob_binding_state_cache.clear()
        self.static_atob_object_state_cache.clear()
        self.runtime_receiver_throw_cache.clear()
        self.invalid_atob_receiver_call_keys.clear()
        self.receiver_state_cache.clear()
        self.callable_method_state_cache.clear()
        self.blocked_atob_expression_ranges.clear()
        self.static_atob_origin_ambiguous = False
        self.static_atob_projection_ambiguous = False
        self.static_atob_projection_ambiguous_expression_ranges.clear()

    def _reset_static_atob_state_epoch(self) -> None:
        self._reset_static_atob_transient_query_state()
        self.rooted_atob_frames = []
        self.rooted_atob_frames_by_call = {}
        self.atob_frame_semantic_keys = {}
        self.atob_callable_attempt_work = 0
        self.atob_binding_state_work = 0

    def _atob_state_epoch_hard_limit_hit(self) -> bool:
        return bool(
            self.resolve_node_cap_hit
            or self.resolve_depth_cap_hit
            or self.execution_graph_depth_cap_hit
            or self.atob_callable_attempt_work_limit_hit
            or self.atob_trace_work_limit_hit
            or self.degraded_replay_total_work_limit_hit
        )

    def _stabilize_atob_state_ledger(self) -> None:
        # Direct effects must be visible before callable discovery asks any state query.
        self.rooted_atob_frames_by_call = {}
        self._collect_atob_state_events()
        fingerprint = self._atob_state_ledger_fingerprint()
        for epoch in range(_MAX_STATIC_RESOLVE_DEPTH + 2):
            self.atob_state_epoch = epoch
            self._reset_static_atob_state_epoch()
            self._collect_rooted_atob_frames()
            if self._atob_state_epoch_hard_limit_hit():
                self.rooted_atob_frames = []
                self.rooted_atob_frames_by_call = {}
                self.atob_frame_semantic_keys = {}
                return
            self._collect_atob_state_events()
            next_fingerprint = self._atob_state_ledger_fingerprint()
            if next_fingerprint == fingerprint:
                self._reset_static_atob_transient_query_state(
                    preserve_binding_state_cache=True,
                )
                return
            fingerprint = next_fingerprint
        self._reset_static_atob_state_epoch()
        self.static_atob_origin_ambiguous = True

    def _static_argument_projections(
        self,
        arguments: list[Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> list[_ArgumentProjection] | None:
        expanded = self._expand_static_arguments(arguments, scope, frame)
        if expanded is None:
            return None
        return [_ArgumentProjection(argument, scope, frame) for argument in expanded]

    def _static_argument_array_projections(
        self,
        argument_array: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> list[_ArgumentProjection] | None:
        if not isinstance(argument_array, dict):
            return None
        expanded = self._expand_static_argument_array(
            argument_array,
            scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if expanded is None:
            return None
        return [_ArgumentProjection(argument, scope, frame) for argument in expanded]

    def _callable_frame_definitely_abrupt(
        self,
        frame: _AtobInvocationFrame,
    ) -> bool:
        function_node = self.function_scope_nodes.get(id(frame.execution_scope))
        if not isinstance(function_node, dict):
            return False
        call_mode = self._function_scope_call_mode(frame.execution_scope)
        if frame.parameter_definitely_abrupt:
            return call_mode != "async"
        if call_mode != "sync":
            return False
        body = function_node.get("body")
        if not isinstance(body, dict) or body.get("type") != "BlockStatement":
            return False
        statements = body.get("body")
        if not isinstance(statements, list):
            return False
        for statement in statements:
            if not isinstance(statement, dict):
                return False
            statement_type = statement.get("type")
            if statement_type == "ThrowStatement":
                return True
            if statement_type == "ReturnStatement":
                return False
        return False

    def _exact_callable_return_expression(
        self,
        frame: _AtobInvocationFrame,
    ) -> dict[str, Any] | None:
        execution_scope = frame.execution_scope
        function_node = self.function_scope_nodes.get(id(execution_scope))
        if not isinstance(function_node, dict):
            return None
        body = function_node.get("body")
        if (
            function_node.get("type") == "ArrowFunctionExpression"
            and isinstance(body, dict)
            and body.get("type") != "BlockStatement"
        ):
            return body
        if not isinstance(body, dict) or body.get("type") != "BlockStatement":
            return None
        statements = body.get("body")
        if not isinstance(statements, list):
            return None
        returns = [
            statement
            for statement in statements
            if isinstance(statement, dict) and statement.get("type") == "ReturnStatement"
        ]
        if len(returns) != 1 or statements[-1] is not returns[0]:
            return None
        prefix = statements[:-1]
        if any(
            isinstance(statement, dict) and statement.get("type") == "ThrowStatement"
            for statement in prefix
        ):
            return None
        for statement in prefix:
            if not isinstance(statement, dict):
                self.static_atob_origin_ambiguous = True
                return None
            statement_type = statement.get("type")
            if statement_type in {"EmptyStatement", "FunctionDeclaration"}:
                continue
            expression = statement.get("expression")
            if (
                statement_type == "ExpressionStatement"
                and isinstance(expression, dict)
                and expression.get("type") == "Literal"
            ):
                continue
            if (
                statement_type == "VariableDeclaration"
                and statement.get("kind") == "const"
                and self._return_prefix_is_exact_intrinsic_capture(statement, frame)
            ):
                continue
            self.static_atob_origin_ambiguous = True
            return None
        argument = returns[0].get("argument")
        return argument if isinstance(argument, dict) else None

    def _return_prefix_is_exact_intrinsic_capture(
        self,
        declaration: dict[str, Any],
        frame: _AtobInvocationFrame,
    ) -> bool:
        declarators = declaration.get("declarations")
        if not isinstance(declarators, list) or not declarators:
            return False
        for declarator in declarators:
            if not isinstance(declarator, dict):
                return False
            target = declarator.get("id")
            initializer = declarator.get("init")
            if (
                not isinstance(target, dict)
                or target.get("type") != "Identifier"
                or not isinstance(initializer, dict)
            ):
                return False
            scope = self.node_scopes.get(id(initializer), frame.execution_scope)
            if not self._atob_intrinsic_is_active(initializer, scope, frame):
                return False
        return True

    def _matching_call_frame(
        self,
        call_node: dict[str, Any],
        caller_frame: _AtobInvocationFrame | None,
    ) -> _AtobInvocationFrame | None:
        return next(
            (
                candidate
                for candidate in self.rooted_atob_frames_by_call.get(id(call_node), ())
                if candidate.caller_frame is caller_frame
            ),
            None,
        )

    def _resolve_callable_target(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> _ResolvedCallableTarget | None:
        if not isinstance(node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None
        node_type = node.get("type")
        if node_type in {"FunctionExpression", "ArrowFunctionExpression"}:
            execution_scope = self.function_node_scopes.get(id(node))
            return (
                _ResolvedCallableTarget(
                    execution_scope,
                    None,
                    lexical_capture_frame=frame,
                    constructable=self._function_scope_is_constructable(execution_scope),
                )
                if execution_scope is not None
                else None
            )
        if node_type in {"ClassDeclaration", "ClassExpression"}:
            execution_scope = self.class_constructor_scopes.get(id(node))
            return (
                _ResolvedCallableTarget(execution_scope, None, constructable=True)
                if execution_scope is not None
                else None
            )
        if node_type in {"ChainExpression", "ParenthesizedExpression"}:
            return self._resolve_callable_target(
                node.get("expression"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "AwaitExpression" and frame is not None:
            settlement = self._atob_await_settlement(node, scope, frame)
            if settlement.settlement != "fulfilled" or settlement.projection is None:
                return None
            return self._resolve_callable_target(
                settlement.projection.node,
                settlement.projection.scope,
                settlement.projection.frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            if not isinstance(expressions, list) or not expressions:
                return None
            return self._resolve_callable_target(
                expressions[-1],
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "ConditionalExpression":
            truthiness = self._static_truthiness(node.get("test"), scope)
            selected = (
                node.get("consequent")
                if truthiness is True
                else node.get("alternate")
                if truthiness is False
                else None
            )
            return self._resolve_callable_target(
                selected,
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "MemberExpression":
            member_name = self._resolved_member_name(node, scope)
            projected_member = (
                self._atob_projected_member_value(
                    node.get("object"),
                    member_name,
                    scope,
                    frame,
                )
                if member_name is not None
                else None
            )
            if projected_member is not None:
                return self._resolve_callable_target(
                    projected_member.node,
                    projected_member.scope,
                    projected_member.frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            intrinsic_capture = self._resolve_atob_intrinsic_capture(
                node,
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
            )
            if intrinsic_capture is not None:
                return _ResolvedCallableTarget(None, node)
            execution_scope = self._resolve_object_method_function(
                node.get("object"),
                self._resolved_member_name(node, scope),
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
            )
            return (
                _ResolvedCallableTarget(
                    execution_scope,
                    None,
                    constructable=self._function_scope_is_constructable(execution_scope),
                )
                if execution_scope is not None
                else None
            )
        if node_type in {"CallExpression", "NewExpression"}:
            if node_type == "CallExpression":
                callee = node.get("callee")
                arguments = node.get("arguments")
                if (
                    isinstance(callee, dict)
                    and callee.get("type") == "MemberExpression"
                    and self._resolved_member_name(callee, scope) == "bind"
                    and isinstance(arguments, list)
                    and arguments
                ):
                    target = self._resolve_callable_target(
                        callee.get("object"),
                        scope,
                        frame,
                        depth=depth + 1,
                        budget=budget,
                        resolving=resolving,
                    )
                    if target is None:
                        return None
                    if target.intrinsic_callee is not None:
                        if not self._callable_method_is_native(
                            "bind",
                            callee.get("object"),
                            callee,
                            scope,
                            frame,
                        ):
                            return None
                    else:
                        state = self._callable_method_state_at(
                            "bind",
                            callee,
                            scope,
                            frame,
                            target_mode="callable",
                            target_scope=target.execution_scope,
                            depth=depth + 1,
                        )
                        if state == "ambiguous":
                            self.static_atob_origin_ambiguous = True
                            return None
                        if state != "native":
                            return None
                    bound_arguments = self._static_argument_projections(
                        arguments[1:],
                        scope,
                        frame,
                    )
                    if bound_arguments is None:
                        return None
                    return _ResolvedCallableTarget(
                        target.execution_scope,
                        target.intrinsic_callee,
                        (*target.bound_arguments, *bound_arguments),
                        target.lexical_capture_frame,
                        target.constructable,
                    )
            creation_frame = self._matching_call_frame(node, frame)
            if creation_frame is None:
                return None
            if node_type == "CallExpression" and not creation_frame.publishes_return_value:
                return None
            return_expression = self._exact_callable_return_expression(creation_frame)
            if return_expression is None:
                return None
            returned = self._resolve_callable_target(
                return_expression,
                creation_frame.execution_scope,
                creation_frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
            if returned is None:
                return None
            return _ResolvedCallableTarget(
                returned.execution_scope,
                returned.intrinsic_callee,
                returned.bound_arguments,
                returned.lexical_capture_frame or creation_frame,
                returned.constructable,
            )
        if node_type != "Identifier":
            return None
        name = node.get("name")
        if not isinstance(name, str):
            return None
        binding = self._lookup_binding(name, scope)
        if binding is None:
            return _ResolvedCallableTarget(None, node) if name == "atob" else None
        if binding.class_node is not None:
            if binding.declaration_start >= self._range_start(
                node
            ) or self._binding_has_prior_write_frame(binding, node, scope, frame):
                return None
            execution_scope = self.class_constructor_scopes.get(id(binding.class_node))
            return (
                _ResolvedCallableTarget(execution_scope, None, constructable=True)
                if execution_scope is not None
                else None
            )
        if binding.kind == "parameter":
            projection = self._parameter_projection(binding, frame)
            if projection is None:
                return None
            return self._resolve_callable_target(
                projection.node,
                projection.scope,
                projection.frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if binding.function_scope is not None:
            return (
                None
                if self._binding_has_prior_write_frame(binding, node, scope, frame)
                else _ResolvedCallableTarget(
                    binding.function_scope,
                    None,
                    constructable=self._function_scope_is_constructable(binding.function_scope),
                )
            )
        if binding.kind not in {"const", "let", "var"}:
            return None
        binding_state = self._static_atob_binding_state_before(
            binding,
            node,
            scope,
            frame,
            resolving=resolving,
        )
        if not binding_state.reachable:
            return None
        if binding_state.reachable and binding_state.value == "native":
            return _ResolvedCallableTarget(None, node)
        if (
            binding_state.reachable
            and binding_state.value == "ambiguous"
            and binding_state.may_be_native
            and not self.atob_trace_work_limit_hit
        ):
            self.static_atob_origin_ambiguous = True
            return None
        current_value = self._exact_binding_value_before(binding, node, scope, frame)
        if current_value is not None and id(binding) not in resolving:
            value_node, value_scope = current_value
            resolving.add(id(binding))
            try:
                return self._resolve_callable_target(
                    value_node,
                    value_scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            finally:
                resolving.remove(id(binding))
        return None

    def _resolve_callable_invocation(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> tuple[_ResolvedCallableTarget, list[_ArgumentProjection]] | None:
        arguments = node.get("arguments")
        callee = node.get("callee")
        if not isinstance(arguments, list) or not isinstance(callee, dict):
            return None
        reflected_capture = self._global_object_method_capture(callee, scope, frame)
        reflected_method = (
            (reflected_capture.owner, reflected_capture.method)
            if reflected_capture is not None
            else None
        )
        target_node: Any = callee
        invocation_method: _CallableMethod | None = None
        supplied: list[_ArgumentProjection] | None
        if reflected_method == ("Reflect", "apply"):
            if len(arguments) != 3 or not self._reflect_apply_is_native(
                node,
                scope,
                frame,
                capture=reflected_capture,
            ):
                return None
            target_node = arguments[0]
            supplied = self._static_argument_array_projections(
                arguments[2],
                scope,
                frame,
            )
        elif callee.get("type") == "MemberExpression" and self._resolved_member_name(
            callee, scope
        ) in {"call", "apply"}:
            resolved_method = self._resolved_member_name(callee, scope)
            if resolved_method == "call":
                invocation_method = "call"
            elif resolved_method == "apply":
                invocation_method = "apply"
            else:
                return None
            target_node = callee.get("object")
            if invocation_method == "apply":
                supplied = (
                    self._static_argument_array_projections(
                        arguments[1],
                        scope,
                        frame,
                    )
                    if len(arguments) == 2
                    else None
                )
            else:
                supplied = self._static_argument_projections(
                    arguments[1:],
                    scope,
                    frame,
                )
        else:
            supplied = self._static_argument_projections(arguments, scope, frame)
        target = self._resolve_callable_target(
            target_node,
            scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if target is None or supplied is None:
            return None
        if (
            target.intrinsic_callee is None
            and self._resolve_class_node(
                target_node,
                scope,
                depth=0,
                budget=[0],
                resolving=set(),
            )
            is not None
        ):
            return None
        if invocation_method is not None:
            if target.intrinsic_callee is not None:
                if not self._callable_method_is_native(
                    invocation_method,
                    target_node,
                    callee,
                    scope,
                    frame,
                ):
                    return None
            else:
                state = self._callable_method_state_at(
                    invocation_method,
                    callee,
                    scope,
                    frame,
                    target_mode="callable",
                    target_scope=target.execution_scope,
                    depth=0,
                )
                if state == "ambiguous":
                    self.static_atob_origin_ambiguous = True
                    return None
                if state != "native":
                    return None
        return target, [*target.bound_arguments, *supplied]

    def _resolve_constructable_invocation(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> tuple[_ResolvedCallableTarget, list[_ArgumentProjection]] | None:
        arguments = node.get("arguments")
        callee = node.get("callee")
        if not isinstance(arguments, list) or not isinstance(callee, dict):
            return None
        supplied = self._static_argument_projections(arguments, scope, frame)
        target = self._resolve_callable_target(
            callee,
            scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if (
            target is None
            or supplied is None
            or not target.constructable
            or target.execution_scope is None
            or target.intrinsic_callee is not None
        ):
            return None
        return target, [*target.bound_arguments, *supplied]

    def _node_is_return_value(
        self,
        node: dict[str, Any],
        execution_scope: _Scope,
    ) -> bool:
        current = node
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict):
                return False
            parent_type = parent.get("type")
            if parent_type == "ReturnStatement":
                return parent.get("argument") is current
            function_node = self.function_scope_nodes.get(id(execution_scope))
            if parent is function_node:
                return bool(
                    function_node.get("type") == "ArrowFunctionExpression"
                    and function_node.get("body") is current
                )
            if parent_type == "SequenceExpression":
                expressions = parent.get("expressions")
                if (
                    not isinstance(expressions, list)
                    or not expressions
                    or expressions[-1] is not current
                ):
                    return False
            elif parent_type == "ConditionalExpression":
                if (
                    parent.get("consequent") is not current
                    and parent.get("alternate") is not current
                ):
                    return False
            elif parent_type == "LogicalExpression":
                if parent.get("left") is not current and parent.get("right") is not current:
                    return False
            elif parent_type not in {"ChainExpression", "ParenthesizedExpression"}:
                return False
            current = parent
        self.execution_graph_depth_cap_hit = True
        return False

    def _projection_identity(
        self,
        projection: _ArgumentProjection,
        *,
        depth: int = 0,
    ) -> tuple[Any, ...]:
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return id(projection.node), id(projection.scope), ()
        node = projection.node
        if node.get("type") == "Identifier":
            name = node.get("name")
            binding = (
                self._lookup_binding(name, projection.scope) if isinstance(name, str) else None
            )
            if binding is not None and binding.kind == "parameter":
                nested = self._parameter_projection(binding, projection.frame)
                if nested is not None:
                    return self._projection_identity(nested, depth=depth + 1)
        return (
            id(node),
            id(projection.scope),
            tuple(
                (name, self._projection_identity(member, depth=depth + 1))
                for name, member in projection.member_projections
            ),
        )

    def _populate_frame_parameters(
        self,
        frame: _AtobInvocationFrame,
        supplied_arguments: list[dict[str, Any]],
    ) -> None:
        self._populate_frame_parameter_projections(
            frame,
            [
                _ArgumentProjection(
                    argument,
                    frame.call_scope,
                    frame.caller_frame,
                )
                for argument in supplied_arguments
            ],
        )

    def _mark_parameter_expression_execution(
        self,
        frame: _AtobInvocationFrame,
        root: dict[str, Any],
        initialized_binding_ids: frozenset[int],
        *,
        depth: int = 0,
    ) -> None:
        """Index the union of parameter-expression nodes on a normal execution path."""
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return
        frame.parameter_execution_node_ids.add(id(root))
        node_type = root.get("type")
        scope = self.node_scopes.get(id(root), frame.execution_scope)

        def mark(child: Any) -> bool:
            if not isinstance(child, dict):
                return False
            self._mark_parameter_expression_execution(
                frame,
                child,
                initialized_binding_ids,
                depth=depth + 1,
            )
            return self._parameter_expression_definitely_abrupt(
                child,
                frame,
                initialized_binding_ids,
                depth=depth + 1,
            )

        if node_type in {
            "ArrowFunctionExpression",
            "FunctionDeclaration",
            "FunctionExpression",
        }:
            return
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            mark(root.get("expression"))
            return
        if node_type == "LogicalExpression":
            left = root.get("left")
            if mark(left):
                return
            operator = root.get("operator")
            truthiness = self._static_truthiness(left, scope)
            nullishness = self._static_nullishness(left, scope)
            if (
                operator == "&&"
                and truthiness is False
                or operator == "||"
                and truthiness is True
                or operator == "??"
                and nullishness is False
            ):
                return
            mark(root.get("right"))
            return
        if node_type == "ConditionalExpression":
            test = root.get("test")
            if mark(test):
                return
            truthiness = self._static_truthiness(test, scope)
            if truthiness is not None:
                mark(root.get("consequent" if truthiness else "alternate"))
                return
            mark(root.get("consequent"))
            mark(root.get("alternate"))
            return
        if node_type == "SequenceExpression":
            for expression in root.get("expressions") or []:
                if mark(expression):
                    break
            return
        if node_type == "MemberExpression":
            owner = root.get("object")
            if mark(owner):
                return
            owner_state = (
                self._identifier_runtime_initialization_state(owner, scope)
                if isinstance(owner, dict) and owner.get("type") == "Identifier"
                else "unknown"
            )
            owner_nullish = bool(
                owner_state == "undefined" or self._static_nullishness(owner, scope) is True
            )
            if root.get("optional") and owner_nullish:
                return
            if not root.get("optional") and owner_nullish:
                return
            if root.get("computed"):
                mark(root.get("property"))
            return
        if node_type in {"CallExpression", "NewExpression"}:
            callee = root.get("callee")
            if mark(callee):
                return
            if (
                node_type == "CallExpression"
                and (root.get("optional") or isinstance(callee, dict) and callee.get("optional"))
                and self._optional_callee_is_definitely_nullish(callee, scope)
            ):
                return
            for argument in root.get("arguments") or []:
                if mark(argument):
                    return
            return
        if node_type == "ArrayExpression":
            for element in root.get("elements") or []:
                if mark(element):
                    break
            return
        if node_type == "ObjectExpression":
            for prop in root.get("properties") or []:
                if not isinstance(prop, dict):
                    continue
                frame.parameter_execution_node_ids.add(id(prop))
                if prop.get("computed") and mark(prop.get("key")):
                    return
                value = (
                    prop.get("argument")
                    if prop.get("type") == "SpreadElement"
                    else prop.get("value")
                )
                if mark(value):
                    return
            return
        ordered_fields: tuple[str, ...] = {
            "AssignmentExpression": ("left", "right"),
            "AssignmentPattern": ("right", "left"),
            "AwaitExpression": ("argument",),
            "BinaryExpression": ("left", "right"),
            "SpreadElement": ("argument",),
            "TaggedTemplateExpression": ("tag", "quasi"),
            "TemplateLiteral": ("expressions",),
            "UnaryExpression": ("argument",),
            "UpdateExpression": ("argument",),
            "YieldExpression": ("argument",),
        }.get(str(node_type), ())
        for field_name in ordered_fields:
            value = root.get(field_name)
            values = value if isinstance(value, list) else [value]
            for child in values:
                if mark(child):
                    return

    def _parameter_reference_is_uninitialized(
        self,
        node: dict[str, Any],
        frame: _AtobInvocationFrame,
        initialized_binding_ids: frozenset[int],
    ) -> bool:
        if node.get("type") != "Identifier" or not self._identifier_is_runtime_reference(node):
            return False
        name = node.get("name")
        scope = self.node_scopes.get(id(node), frame.execution_scope)
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        return bool(
            binding is not None
            and binding.kind == "parameter"
            and self._nearest_function_scope(binding.scope) is frame.execution_scope
            and id(binding) not in initialized_binding_ids
        )

    def _parameter_expression_definitely_abrupt(
        self,
        node: Any,
        frame: _AtobInvocationFrame,
        initialized_binding_ids: frozenset[int],
        *,
        depth: int = 0,
    ) -> bool:
        """Return true only when every normal path reaches an uninitialized parameter."""
        if not isinstance(node, dict):
            return False
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return False
        if self._parameter_reference_is_uninitialized(
            node,
            frame,
            initialized_binding_ids,
        ):
            return True
        node_type = node.get("type")
        scope = self.node_scopes.get(id(node), frame.execution_scope)
        if node_type in {
            "ArrowFunctionExpression",
            "FunctionDeclaration",
            "FunctionExpression",
        }:
            return False
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._parameter_expression_definitely_abrupt(
                node.get("expression"),
                frame,
                initialized_binding_ids,
                depth=depth + 1,
            )
        if node_type == "LogicalExpression":
            left = node.get("left")
            if self._parameter_expression_definitely_abrupt(
                left,
                frame,
                initialized_binding_ids,
                depth=depth + 1,
            ):
                return True
            operator = node.get("operator")
            truthiness = self._static_truthiness(left, scope)
            nullishness = self._static_nullishness(left, scope)
            right_required = bool(
                operator == "&&"
                and truthiness is True
                or operator == "||"
                and truthiness is False
                or operator == "??"
                and nullishness is True
            )
            return bool(
                right_required
                and self._parameter_expression_definitely_abrupt(
                    node.get("right"),
                    frame,
                    initialized_binding_ids,
                    depth=depth + 1,
                )
            )
        if node_type == "ConditionalExpression":
            test = node.get("test")
            if self._parameter_expression_definitely_abrupt(
                test,
                frame,
                initialized_binding_ids,
                depth=depth + 1,
            ):
                return True
            truthiness = self._static_truthiness(test, scope)
            if truthiness is not None:
                return self._parameter_expression_definitely_abrupt(
                    node.get("consequent" if truthiness else "alternate"),
                    frame,
                    initialized_binding_ids,
                    depth=depth + 1,
                )
            return all(
                self._parameter_expression_definitely_abrupt(
                    node.get(branch),
                    frame,
                    initialized_binding_ids,
                    depth=depth + 1,
                )
                for branch in ("consequent", "alternate")
            )
        if node_type == "MemberExpression":
            owner = node.get("object")
            if self._parameter_expression_definitely_abrupt(
                owner,
                frame,
                initialized_binding_ids,
                depth=depth + 1,
            ):
                return True
            if node.get("optional"):
                owner_state = (
                    self._identifier_runtime_initialization_state(owner, scope)
                    if isinstance(owner, dict) and owner.get("type") == "Identifier"
                    else "unknown"
                )
                nullishness = self._static_nullishness(owner, scope)
                if owner_state == "undefined" or nullishness is True:
                    return False
                if nullishness is None:
                    return False
            elif (
                isinstance(owner, dict)
                and owner.get("type") == "Identifier"
                and self._identifier_runtime_initialization_state(owner, scope) == "undefined"
                or self._static_nullishness(owner, scope) is True
            ):
                return True
            return bool(
                node.get("computed")
                and self._parameter_expression_definitely_abrupt(
                    node.get("property"),
                    frame,
                    initialized_binding_ids,
                    depth=depth + 1,
                )
            )
        if node_type in {"CallExpression", "NewExpression"}:
            callee = node.get("callee")
            if self._parameter_expression_definitely_abrupt(
                callee,
                frame,
                initialized_binding_ids,
                depth=depth + 1,
            ):
                return True
            if (
                node.get("optional")
                or isinstance(callee, dict)
                and callee.get("type") == "MemberExpression"
                and callee.get("optional")
            ) and self._optional_callee_is_definitely_nullish(callee, scope):
                return False
            for argument in node.get("arguments") or []:
                if self._parameter_expression_definitely_abrupt(
                    argument,
                    frame,
                    initialized_binding_ids,
                    depth=depth + 1,
                ):
                    return True
            target = self._unwrap_parenthesized(callee)
            if (
                node_type == "CallExpression"
                and isinstance(target, dict)
                and target.get("type") in {"ArrowFunctionExpression", "FunctionExpression"}
                and not target.get("async")
                and not target.get("generator")
            ):
                body = target.get("body")
                if isinstance(body, dict) and body.get("type") != "BlockStatement":
                    return self._parameter_expression_definitely_abrupt(
                        body,
                        frame,
                        initialized_binding_ids,
                        depth=depth + 1,
                    )
                if isinstance(body, dict):
                    for statement in body.get("body") or []:
                        if not isinstance(statement, dict):
                            continue
                        statement_type = statement.get("type")
                        expression = (
                            statement.get("argument")
                            if statement_type in {"ReturnStatement", "ThrowStatement"}
                            else statement.get("expression")
                            if statement_type == "ExpressionStatement"
                            else None
                        )
                        if self._parameter_expression_definitely_abrupt(
                            expression,
                            frame,
                            initialized_binding_ids,
                            depth=depth + 1,
                        ):
                            return True
                        if statement_type in {"ReturnStatement", "ThrowStatement"}:
                            return bool(statement_type == "ThrowStatement")
            if self._callee_is_definitely_noncallable(callee, scope):
                return True
            return False
        ordered_fields: tuple[str, ...] = {
            "AssignmentExpression": ("left", "right"),
            "AssignmentPattern": ("right", "left"),
            "AwaitExpression": ("argument",),
            "BinaryExpression": ("left", "right"),
            "NewExpression": ("callee", "arguments"),
            "SequenceExpression": ("expressions",),
            "SpreadElement": ("argument",),
            "TaggedTemplateExpression": ("tag", "quasi"),
            "TemplateLiteral": ("expressions",),
            "UnaryExpression": ("argument",),
            "UpdateExpression": ("argument",),
            "YieldExpression": ("argument",),
        }.get(str(node_type), ())
        for field_name in ordered_fields:
            value = node.get(field_name)
            values = value if isinstance(value, list) else [value]
            for child in values:
                if self._parameter_expression_definitely_abrupt(
                    child,
                    frame,
                    initialized_binding_ids,
                    depth=depth + 1,
                ):
                    return True
        if node_type == "ArrayExpression":
            return any(
                self._parameter_expression_definitely_abrupt(
                    element,
                    frame,
                    initialized_binding_ids,
                    depth=depth + 1,
                )
                for element in node.get("elements") or []
            )
        if node_type == "ObjectExpression":
            for prop in node.get("properties") or []:
                if not isinstance(prop, dict):
                    continue
                if prop.get("computed") and self._parameter_expression_definitely_abrupt(
                    prop.get("key"),
                    frame,
                    initialized_binding_ids,
                    depth=depth + 1,
                ):
                    return True
                value = (
                    prop.get("argument")
                    if prop.get("type") == "SpreadElement"
                    else prop.get("value")
                )
                if self._parameter_expression_definitely_abrupt(
                    value,
                    frame,
                    initialized_binding_ids,
                    depth=depth + 1,
                ):
                    return True
        return False

    def _parameter_supplied_is_definitely_nullish(
        self,
        supplied: dict[str, Any] | None,
        scope: _Scope,
        supplied_frame: _AtobInvocationFrame | None,
        projections: Mapping[int, _ArgumentProjection],
    ) -> bool:
        if supplied is None or self._argument_is_definitely_undefined(
            supplied,
            scope,
            supplied_frame,
            local_projections=projections,
        ):
            return True
        current = supplied
        current_scope = scope
        current_frame = supplied_frame
        resolving: set[int] = set()
        for _depth in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            if current.get("type") != "Identifier":
                return self._static_nullishness(current, current_scope) is True
            name = current.get("name")
            binding = self._lookup_binding(name, current_scope) if isinstance(name, str) else None
            if binding is None or binding.kind != "parameter" or id(binding) in resolving:
                return self._static_nullishness(current, current_scope) is True
            projection = projections.get(id(binding))
            if projection is None:
                projection = self._parameter_projection(binding, current_frame)
            if projection is None:
                return False
            resolving.add(id(binding))
            current = projection.node
            current_scope = projection.scope
            current_frame = projection.frame
        self.execution_graph_depth_cap_hit = True
        return False

    def _parameter_supplied_is_definitely_noniterable(
        self,
        supplied: dict[str, Any] | None,
        scope: _Scope,
        supplied_frame: _AtobInvocationFrame | None,
        projections: Mapping[int, _ArgumentProjection],
    ) -> bool:
        if self._parameter_supplied_is_definitely_nullish(
            supplied,
            scope,
            supplied_frame,
            projections,
        ):
            return True
        if not isinstance(supplied, dict):
            return False
        node_type = supplied.get("type")
        if node_type == "Literal":
            return not isinstance(supplied.get("value"), str)
        return False

    def _plan_parameter_pattern(
        self,
        pattern: Any,
        supplied: dict[str, Any] | None,
        supplied_scope: _Scope,
        supplied_frame: _AtobInvocationFrame | None,
        frame: _AtobInvocationFrame,
        initialized_binding_ids: set[int],
        projections: dict[int, _ArgumentProjection],
        active_default_ids: set[int],
        *,
        depth: int,
        budget: list[int],
    ) -> bool:
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return True
        if not self._parameter_projection_work_available(budget) or not isinstance(pattern, dict):
            return True
        pattern_type = pattern.get("type")
        if pattern_type == "AssignmentPattern":
            left = pattern.get("left")
            right = pattern.get("right")
            if not isinstance(left, dict) or not isinstance(right, dict):
                return True
            supplied_is_unknown = bool(
                isinstance(supplied, dict)
                and supplied.get("type") == "Identifier"
                and supplied.get("name") == "__bundleinspector_parameter_unknown__"
            )
            default_may_execute = bool(
                supplied_is_unknown
                or supplied is None
                or self._argument_is_definitely_undefined(
                    supplied,
                    supplied_scope,
                    supplied_frame,
                    local_projections=projections,
                )
            )
            if default_may_execute:
                active_default_ids.add(id(pattern))
                initialized = frozenset(initialized_binding_ids)
                self._mark_parameter_expression_execution(
                    frame,
                    right,
                    initialized,
                )
                if self._parameter_expression_definitely_abrupt(
                    right,
                    frame,
                    initialized,
                ):
                    if not supplied_is_unknown:
                        frame.parameter_abrupt_range = self._node_range(right)
                        return False
                if not supplied_is_unknown:
                    supplied = right
                    supplied_scope = frame.execution_scope
                    supplied_frame = frame
            return self._plan_parameter_pattern(
                left,
                supplied,
                supplied_scope,
                supplied_frame,
                frame,
                initialized_binding_ids,
                projections,
                active_default_ids,
                depth=depth + 1,
                budget=budget,
            )
        if pattern_type == "Identifier":
            name = pattern.get("name")
            binding = frame.execution_scope.bindings.get(name) if isinstance(name, str) else None
            if binding is not None:
                initialized_binding_ids.add(id(binding))
                if supplied is not None:
                    projections[id(binding)] = _ArgumentProjection(
                        supplied,
                        supplied_scope,
                        supplied_frame,
                    )
            return True
        if pattern_type == "RestElement":
            return self._plan_parameter_pattern(
                pattern.get("argument"),
                supplied,
                supplied_scope,
                supplied_frame,
                frame,
                initialized_binding_ids,
                projections,
                active_default_ids,
                depth=depth + 1,
                budget=budget,
            )
        if pattern_type == "ObjectPattern":
            if self._parameter_supplied_is_definitely_nullish(
                supplied,
                supplied_scope,
                supplied_frame,
                projections,
            ):
                frame.parameter_abrupt_range = self._node_range(pattern)
                return False
            container = self._parameter_projection_container(
                supplied,
                supplied_scope,
                supplied_frame,
                expected_type="ObjectExpression",
                depth=depth + 1,
                budget=budget,
                resolving=set(),
                local_projections=projections,
            )
            values_by_name: dict[str, dict[str, Any]] = {}
            container_scope = supplied_scope
            container_frame = supplied_frame
            if container is not None:
                container_node, container_scope, container_frame = container
                for prop in container_node.get("properties") or []:
                    if not isinstance(prop, dict) or prop.get("type") != "Property":
                        continue
                    name = _static_property_name(prop)
                    value = prop.get("value")
                    if name is not None and isinstance(value, dict):
                        values_by_name[name] = value
            unknown_value = {
                "type": "Identifier",
                "name": "__bundleinspector_parameter_unknown__",
            }
            for prop in pattern.get("properties") or []:
                if not isinstance(prop, dict):
                    continue
                if prop.get("type") == "RestElement":
                    if not self._plan_parameter_pattern(
                        prop.get("argument"),
                        unknown_value,
                        supplied_scope,
                        supplied_frame,
                        frame,
                        initialized_binding_ids,
                        projections,
                        active_default_ids,
                        depth=depth + 1,
                        budget=budget,
                    ):
                        return False
                    continue
                key = prop.get("key")
                if prop.get("computed") and isinstance(key, dict):
                    initialized = frozenset(initialized_binding_ids)
                    self._mark_parameter_expression_execution(
                        frame,
                        key,
                        initialized,
                    )
                    if self._parameter_expression_definitely_abrupt(
                        key,
                        frame,
                        initialized,
                    ):
                        frame.parameter_abrupt_range = self._node_range(key)
                        return False
                target = prop.get("value")
                if not isinstance(target, dict):
                    continue
                property_name = _static_property_name(prop)
                property_value = (
                    values_by_name.get(property_name)
                    if property_name is not None and container is not None
                    else unknown_value
                )
                if (
                    property_name is not None
                    and container is not None
                    and property_name not in values_by_name
                ):
                    property_value = None
                if not self._plan_parameter_pattern(
                    target,
                    property_value,
                    container_scope,
                    container_frame,
                    frame,
                    initialized_binding_ids,
                    projections,
                    active_default_ids,
                    depth=depth + 1,
                    budget=budget,
                ):
                    return False
            return True
        if pattern_type == "ArrayPattern":
            if self._parameter_supplied_is_definitely_noniterable(
                supplied,
                supplied_scope,
                supplied_frame,
                projections,
            ):
                frame.parameter_abrupt_range = self._node_range(pattern)
                return False
            container = self._parameter_projection_container(
                supplied,
                supplied_scope,
                supplied_frame,
                expected_type="ArrayExpression",
                depth=depth + 1,
                budget=budget,
                resolving=set(),
                local_projections=projections,
            )
            elements: list[Any] = []
            container_scope = supplied_scope
            container_frame = supplied_frame
            if container is not None:
                container_node, container_scope, container_frame = container
                raw_elements = container_node.get("elements")
                elements = raw_elements if isinstance(raw_elements, list) else []
            unknown_value = {
                "type": "Identifier",
                "name": "__bundleinspector_parameter_unknown__",
            }
            for index, element_pattern in enumerate(pattern.get("elements") or []):
                if not isinstance(element_pattern, dict):
                    continue
                if element_pattern.get("type") == "RestElement":
                    rest_value = (
                        {
                            "type": "ArrayExpression",
                            "elements": [
                                element for element in elements[index:] if isinstance(element, dict)
                            ],
                        }
                        if container is not None
                        else unknown_value
                    )
                    if not self._plan_parameter_pattern(
                        element_pattern,
                        rest_value,
                        container_scope,
                        container_frame,
                        frame,
                        initialized_binding_ids,
                        projections,
                        active_default_ids,
                        depth=depth + 1,
                        budget=budget,
                    ):
                        return False
                    break
                value = (
                    elements[index]
                    if container is not None
                    and index < len(elements)
                    and isinstance(elements[index], dict)
                    else None
                    if container is not None
                    else unknown_value
                )
                if not self._plan_parameter_pattern(
                    element_pattern,
                    value,
                    container_scope,
                    container_frame,
                    frame,
                    initialized_binding_ids,
                    projections,
                    active_default_ids,
                    depth=depth + 1,
                    budget=budget,
                ):
                    return False
            return True
        return True

    def _build_parameter_execution_plan(
        self,
        frame: _AtobInvocationFrame,
        supplied_arguments: list[_ArgumentProjection],
    ) -> tuple[dict[int, _ArgumentProjection], set[int]]:
        function_node = self.function_scope_nodes.get(id(frame.execution_scope))
        parameters = function_node.get("params", []) if isinstance(function_node, dict) else []
        if not isinstance(parameters, list):
            return {}, set()
        pending_parameter_nodes = [
            parameter for parameter in reversed(parameters) if isinstance(parameter, dict)
        ]
        while pending_parameter_nodes:
            parameter_node = pending_parameter_nodes.pop()
            node_id = id(parameter_node)
            if node_id in frame.parameter_node_ids:
                continue
            frame.parameter_node_ids.add(node_id)
            if len(frame.parameter_node_ids) > _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
                frame.parameter_node_ids.clear()
                frame.parameter_execution_node_ids.clear()
                return {}, set()
            for key, value in parameter_node.items():
                if key in {"comments", "loc", "range", "tokens"}:
                    continue
                if isinstance(value, dict):
                    pending_parameter_nodes.append(value)
                elif isinstance(value, list):
                    pending_parameter_nodes.extend(
                        child for child in reversed(value) if isinstance(child, dict)
                    )
        projections: dict[int, _ArgumentProjection] = {}
        active_default_ids: set[int] = set()
        initialized_binding_ids: set[int] = set()
        budget = [0]
        for index, parameter in enumerate(parameters):
            if not isinstance(parameter, dict):
                continue
            supplied_projection = (
                supplied_arguments[index] if index < len(supplied_arguments) else None
            )
            if parameter.get("type") == "RestElement":
                rest_arguments = supplied_arguments[index:]
                rest_scope = rest_arguments[0].scope if rest_arguments else frame.call_scope
                rest_frame = rest_arguments[0].frame if rest_arguments else frame.caller_frame
                supplied_projection = _ArgumentProjection(
                    {
                        "type": "ArrayExpression",
                        "elements": [argument.node for argument in rest_arguments],
                    },
                    rest_scope,
                    rest_frame,
                )
            if not self._plan_parameter_pattern(
                parameter,
                supplied_projection.node if supplied_projection is not None else None,
                supplied_projection.scope if supplied_projection is not None else frame.call_scope,
                supplied_projection.frame
                if supplied_projection is not None
                else frame.caller_frame,
                frame,
                initialized_binding_ids,
                projections,
                active_default_ids,
                depth=0,
                budget=budget,
            ):
                frame.parameter_definitely_abrupt = True
                break
            if parameter.get("type") == "RestElement":
                break
        frame.parameter_plan_identity = tuple(
            sorted(
                self._node_range(node)
                for node in self.nodes
                if id(node) in frame.parameter_execution_node_ids
                and self._node_range(node)[1] > self._node_range(node)[0]
            )
        )
        return projections, active_default_ids

    def _populate_frame_parameter_projections(
        self,
        frame: _AtobInvocationFrame,
        supplied_arguments: list[_ArgumentProjection],
    ) -> None:
        function_node = self.function_scope_nodes.get(id(frame.execution_scope))
        parameters = function_node.get("params", []) if isinstance(function_node, dict) else []
        if not isinstance(parameters, list):
            return
        planned_projections, planned_active_default_ids = self._build_parameter_execution_plan(
            frame, supplied_arguments
        )
        projections: dict[int, _ArgumentProjection] = {}
        active_default_ids: set[int] = set()
        budget = [0]
        for index, parameter in enumerate(parameters):
            if not isinstance(parameter, dict):
                return
            target: Any = parameter
            supplied_projection: _ArgumentProjection | None
            if parameter.get("type") == "RestElement":
                target = parameter
                rest_arguments = supplied_arguments[index:]
                rest_scope = rest_arguments[0].scope if rest_arguments else frame.call_scope
                rest_frame = rest_arguments[0].frame if rest_arguments else frame.caller_frame
                if any(
                    argument.scope is not rest_scope or argument.frame is not rest_frame
                    for argument in rest_arguments
                ):
                    return
                supplied_projection = _ArgumentProjection(
                    {
                        "type": "ArrayExpression",
                        "elements": [argument.node for argument in rest_arguments],
                    },
                    rest_scope,
                    rest_frame,
                )
            else:
                supplied_projection = (
                    supplied_arguments[index] if index < len(supplied_arguments) else None
                )
            if not self._project_parameter_pattern(
                target,
                supplied_projection.node if supplied_projection is not None else None,
                supplied_projection.scope if supplied_projection is not None else frame.call_scope,
                supplied_projection.frame
                if supplied_projection is not None
                else frame.caller_frame,
                frame,
                projections,
                active_default_ids,
                depth=0,
                budget=budget,
            ):
                return
            if parameter.get("type") == "RestElement":
                break
        if not frame.parameter_definitely_abrupt:
            frame.parameter_projections.update(projections)
        frame.parameter_projections.update(planned_projections)
        frame.active_default_ids.update(planned_active_default_ids)

    def _project_parameter_pattern(
        self,
        pattern: Any,
        supplied: dict[str, Any] | None,
        supplied_scope: _Scope,
        supplied_frame: _AtobInvocationFrame | None,
        frame: _AtobInvocationFrame,
        projections: dict[int, _ArgumentProjection],
        active_default_ids: set[int],
        *,
        depth: int,
        budget: list[int],
    ) -> bool:
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return False
        if not self._parameter_projection_work_available(budget):
            return False
        if not isinstance(pattern, dict):
            return False

        pattern_type = pattern.get("type")
        if pattern_type == "AssignmentPattern":
            left = pattern.get("left")
            right = pattern.get("right")
            if not isinstance(left, dict) or not isinstance(right, dict):
                return False
            if supplied is None or self._argument_is_definitely_undefined(
                supplied,
                supplied_scope,
                supplied_frame,
                local_projections=projections,
            ):
                supplied = right
                supplied_scope = frame.execution_scope
                supplied_frame = frame
                active_default_ids.add(id(pattern))
            return self._project_parameter_pattern(
                left,
                supplied,
                supplied_scope,
                supplied_frame,
                frame,
                projections,
                active_default_ids,
                depth=depth + 1,
                budget=budget,
            )

        if pattern_type == "Identifier":
            name = pattern.get("name")
            binding = frame.execution_scope.bindings.get(name) if isinstance(name, str) else None
            if binding is None:
                return False
            if supplied is not None:
                projections[id(binding)] = _ArgumentProjection(
                    supplied,
                    supplied_scope,
                    supplied_frame,
                )
            return True

        if pattern_type == "RestElement":
            argument = pattern.get("argument")
            return bool(
                isinstance(argument, dict)
                and supplied is not None
                and supplied.get("type") == "ArrayExpression"
                and self._project_parameter_pattern(
                    argument,
                    supplied,
                    supplied_scope,
                    supplied_frame,
                    frame,
                    projections,
                    active_default_ids,
                    depth=depth + 1,
                    budget=budget,
                )
            )

        if pattern_type == "ArrayPattern":
            container = self._parameter_projection_container(
                supplied,
                supplied_scope,
                supplied_frame,
                expected_type="ArrayExpression",
                depth=depth + 1,
                budget=budget,
                resolving=set(),
                local_projections=projections,
            )
            if container is None:
                return False
            container_node, container_scope, container_frame = container
            elements = container_node.get("elements")
            pattern_elements = pattern.get("elements")
            if not isinstance(elements, list) or not isinstance(pattern_elements, list):
                return False
            for element in elements:
                if not self._parameter_projection_work_available(budget):
                    return False
                if element is not None and (
                    not isinstance(element, dict) or element.get("type") == "SpreadElement"
                ):
                    return False
            for element_index, element_pattern in enumerate(pattern_elements):
                if element_pattern is None:
                    continue
                if not isinstance(element_pattern, dict):
                    return False
                if element_pattern.get("type") == "RestElement":
                    if element_index != len(pattern_elements) - 1:
                        return False
                    rest_value: dict[str, Any] = {
                        "type": "ArrayExpression",
                        "elements": list(elements[element_index:]),
                    }
                    return self._project_parameter_pattern(
                        element_pattern,
                        rest_value,
                        container_scope,
                        container_frame,
                        frame,
                        projections,
                        active_default_ids,
                        depth=depth + 1,
                        budget=budget,
                    )
                element_value = elements[element_index] if element_index < len(elements) else None
                if not self._project_parameter_pattern(
                    element_pattern,
                    element_value if isinstance(element_value, dict) else None,
                    container_scope,
                    container_frame,
                    frame,
                    projections,
                    active_default_ids,
                    depth=depth + 1,
                    budget=budget,
                ):
                    return False
            return True

        if pattern_type == "ObjectPattern":
            container = self._parameter_projection_container(
                supplied,
                supplied_scope,
                supplied_frame,
                expected_type="ObjectExpression",
                depth=depth + 1,
                budget=budget,
                resolving=set(),
                local_projections=projections,
            )
            if container is None:
                return False
            container_node, container_scope, container_frame = container
            properties = container_node.get("properties")
            pattern_properties = pattern.get("properties")
            if not isinstance(properties, list) or not isinstance(pattern_properties, list):
                return False
            values_by_name: dict[str, dict[str, Any]] = {}
            for prop in properties:
                if not self._parameter_projection_work_available(budget):
                    return False
                if (
                    not isinstance(prop, dict)
                    or prop.get("type") != "Property"
                    or prop.get("kind", "init") != "init"
                    or prop.get("method", False)
                ):
                    return False
                property_name = _static_property_name(prop)
                property_value = prop.get("value")
                if property_name is None or not isinstance(property_value, dict):
                    return False
                values_by_name[property_name] = property_value
            for prop in pattern_properties:
                if not self._parameter_projection_work_available(budget):
                    return False
                if (
                    not isinstance(prop, dict)
                    or prop.get("type") != "Property"
                    or prop.get("kind", "init") != "init"
                    or prop.get("method", False)
                ):
                    return False
                property_name = _static_property_name(prop)
                target = prop.get("value")
                if property_name is None or not isinstance(target, dict):
                    return False
                if not self._project_parameter_pattern(
                    target,
                    values_by_name.get(property_name),
                    container_scope,
                    container_frame,
                    frame,
                    projections,
                    active_default_ids,
                    depth=depth + 1,
                    budget=budget,
                ):
                    return False
            return True

        return False

    def _parameter_projection_work_available(self, budget: list[int]) -> bool:
        budget[0] += 1
        if budget[0] <= _MAX_STATIC_RESOLVE_NODES:
            return True
        self.resolve_node_cap_hit = True
        return False

    def _parameter_projection_container(
        self,
        node: dict[str, Any] | None,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        expected_type: Literal["ArrayExpression", "ObjectExpression"],
        depth: int,
        budget: list[int],
        resolving: set[int],
        local_projections: Mapping[int, _ArgumentProjection] | None = None,
    ) -> tuple[dict[str, Any], _Scope, _AtobInvocationFrame | None] | None:
        if node is None:
            return None
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return None
        if not self._parameter_projection_work_available(budget):
            return None
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            expression = node.get("expression")
            return (
                self._parameter_projection_container(
                    expression,
                    scope,
                    frame,
                    expected_type=expected_type,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                    local_projections=local_projections,
                )
                if isinstance(expression, dict)
                else None
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            selected = expressions[-1] if isinstance(expressions, list) and expressions else None
            return (
                self._parameter_projection_container(
                    selected,
                    scope,
                    frame,
                    expected_type=expected_type,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                    local_projections=local_projections,
                )
                if isinstance(selected, dict)
                else None
            )
        if node_type == "ConditionalExpression":
            truthiness = self._static_truthiness(node.get("test"), scope)
            if truthiness is None:
                return None
            selected = node.get("consequent" if truthiness else "alternate")
            return (
                self._parameter_projection_container(
                    selected,
                    scope,
                    frame,
                    expected_type=expected_type,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                    local_projections=local_projections,
                )
                if isinstance(selected, dict)
                else None
            )
        if node_type == expected_type:
            return node, scope, frame
        if node_type != "Identifier":
            return None
        name = node.get("name")
        if not isinstance(name, str):
            return None
        binding = self._lookup_binding(name, scope)
        if binding is not None and binding.kind == "parameter":
            projection = (
                local_projections.get(id(binding)) if local_projections is not None else None
            )
            if projection is None:
                projection = self._parameter_projection(binding, frame)
            if projection is None:
                return None
            return self._parameter_projection_container(
                projection.node,
                projection.scope,
                projection.frame,
                expected_type=expected_type,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                local_projections=local_projections,
            )
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or not self._binding_is_stable_at(binding, node, scope)
            or id(binding) in resolving
            or not self._parameter_projection_binding_unobserved_before(
                binding,
                node,
                budget,
                frame,
            )
        ):
            return None
        resolving.add(id(binding))
        try:
            return self._parameter_projection_container(
                binding.init,
                binding.scope,
                frame,
                expected_type=expected_type,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                local_projections=local_projections,
            )
        finally:
            resolving.remove(id(binding))

    def _parameter_projection_binding_unobserved_before(
        self,
        binding: _Binding,
        use_node: dict[str, Any],
        budget: list[int],
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        use_start = self._range_start(use_node)
        use_scope = self.node_scopes.get(id(use_node), binding.scope)
        use_execution_scope = self._nearest_function_scope(use_scope)
        self._ensure_object_owner_reference_index()
        assert self.object_owner_alias_edges is not None
        pending = [(binding, binding.declaration_start, use_start)]
        seen: set[int] = set()
        while pending:
            if not self._parameter_projection_work_available(budget):
                return False
            current, identity_start, identity_end = pending.pop()
            current_id = id(current)
            if current_id in seen:
                continue
            seen.add(current_id)
            current_execution_scope = self._nearest_function_scope(current.scope)
            for candidate in self._object_owner_unsafe_nodes_for(
                current,
                "*",
                current.scope,
            ):
                if not self._parameter_projection_work_available(budget):
                    return False
                candidate_start = self._range_start(candidate)
                candidate_scope = self.node_scopes.get(id(candidate), current.scope)
                if (
                    self._nearest_function_scope(candidate_scope) is current_execution_scope
                    and current_execution_scope is use_execution_scope
                    and not identity_start <= candidate_start < identity_end
                ):
                    continue
                if self._effect_nodes_occur_before(
                    (candidate,),
                    use_node,
                    use_scope,
                    frame,
                ):
                    return False
            for alias_start, alias_binding in self.object_owner_alias_edges.get(
                current_id,
                (),
            ):
                if current_execution_scope is use_execution_scope and alias_start >= identity_end:
                    continue
                pending.append(
                    (
                        alias_binding,
                        alias_start,
                        identity_end,
                    )
                )
        return True

    def _direct_aggregate_binding_initialized_before(
        self,
        binding: _Binding,
        reference: dict[str, Any],
        reference_scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        if binding.init is None:
            return False
        binding_execution_scope = self._nearest_function_scope(binding.scope)
        reference_execution_scope = self._nearest_function_scope(reference_scope)
        initialized = (
            binding.declaration_start < self._range_start(reference)
            if binding_execution_scope is reference_execution_scope
            else self._effect_nodes_occur_before(
                (binding.init,),
                reference,
                reference_scope,
                frame,
            )
        )
        return initialized and not self._binding_has_prior_write_frame(
            binding,
            reference,
            reference_scope,
            frame,
        )

    def _direct_aggregate_root_binding(
        self,
        binding: _Binding,
        reference: dict[str, Any],
        reference_scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
    ) -> tuple[_Binding, dict[str, Any], _Scope, _AtobInvocationFrame | None] | None:
        current = binding
        current_reference = reference
        current_scope = reference_scope
        seen: set[int] = set()
        while True:
            if depth > _MAX_STATIC_RESOLVE_DEPTH:
                self.resolve_depth_cap_hit = True
                return None
            if not self._parameter_projection_work_available(budget):
                return None
            current_id = id(current)
            if current_id in seen:
                return None
            seen.add(current_id)
            initializer = current.init
            if (
                current.kind not in {"const", "let", "var"}
                or not isinstance(initializer, dict)
                or not self._direct_aggregate_binding_initialized_before(
                    current,
                    current_reference,
                    current_scope,
                    frame,
                )
            ):
                return None
            if initializer.get("type") in {"ArrayExpression", "ObjectExpression"}:
                execution_scope = self._nearest_function_scope(current.scope)
                root_frame = (
                    None
                    if execution_scope is self.root_scope
                    else self._matching_frame_graph(execution_scope, frame)
                )
                if execution_scope is not self.root_scope and root_frame is None:
                    return None
                return current, initializer, current.scope, root_frame
            if initializer.get("type") != "Identifier":
                return None
            name = initializer.get("name")
            initializer_scope = self.node_scopes.get(id(initializer), current.scope)
            parent_binding = (
                self._lookup_binding(name, initializer_scope) if isinstance(name, str) else None
            )
            if parent_binding is None:
                return None
            current = parent_binding
            current_reference = initializer
            current_scope = initializer_scope
            depth += 1

    def _direct_aggregate_member_result_has_unsafe_followup(
        self,
        member: dict[str, Any],
    ) -> bool:
        current = member
        transparent_expressions = {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict):
                return False
            parent_type = parent.get("type")
            if parent_type in transparent_expressions and parent.get("expression") is current:
                current = parent
                continue
            if parent_type == "MemberExpression" and parent.get("object") is current:
                return True
            if parent_type == "SpreadElement" and parent.get("argument") is current:
                return True
            if parent_type == "ForOfStatement" and parent.get("right") is current:
                return True
            if (
                parent_type == "YieldExpression"
                and parent.get("delegate")
                and parent.get("argument") is current
            ):
                return True
            if parent_type == "VariableDeclarator" and parent.get("init") is current:
                pattern = parent.get("id")
                return bool(
                    isinstance(pattern, dict)
                    and pattern.get("type") in {"ArrayPattern", "ObjectPattern"}
                )
            if parent_type == "AssignmentExpression" and parent.get("right") is current:
                pattern = parent.get("left")
                return bool(
                    isinstance(pattern, dict)
                    and pattern.get("type") in {"ArrayPattern", "ObjectPattern"}
                )
            return False
        self.execution_graph_depth_cap_hit = True
        return True

    def _direct_aggregate_value_is_proven_primitive(
        self,
        node: Any,
        scope: _Scope,
        budget: list[int],
        *,
        depth: int = 0,
        resolving: set[int] | None = None,
    ) -> bool:
        if not isinstance(node, dict):
            return False
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return False
        if not self._parameter_projection_work_available(budget):
            return False
        if resolving is None:
            resolving = set()
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._direct_aggregate_value_is_proven_primitive(
                node.get("expression"),
                scope,
                budget,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "Literal":
            if node.get("regex") is not None:
                return False
            if node.get("bigint") is not None:
                return True
            value = node.get("value")
            return bool(
                value is None
                or type(value) in {bool, int, str}
                or isinstance(value, float)
                and math.isfinite(value)
            )
        if node_type == "TemplateLiteral":
            expressions = node.get("expressions")
            quasis = node.get("quasis")
            return bool(
                isinstance(expressions, list)
                and isinstance(quasis, list)
                and len(quasis) == len(expressions) + 1
            )
        if node_type == "UnaryExpression":
            return bool(
                node.get("operator") in {"!", "+", "-", "~", "delete", "typeof", "void"}
                and isinstance(node.get("argument"), dict)
            )
        if node_type == "BinaryExpression":
            return bool(
                node.get("operator")
                in {
                    "!=",
                    "!==",
                    "%",
                    "&",
                    "*",
                    "**",
                    "+",
                    "-",
                    "/",
                    "<",
                    "<<",
                    "<=",
                    "==",
                    "===",
                    ">",
                    ">=",
                    ">>",
                    ">>>",
                    "^",
                    "in",
                    "instanceof",
                    "|",
                }
                and isinstance(node.get("left"), dict)
                and isinstance(node.get("right"), dict)
            )
        if node_type == "UpdateExpression":
            return bool(
                node.get("operator") in {"++", "--"} and isinstance(node.get("argument"), dict)
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return bool(
                isinstance(expressions, list)
                and expressions
                and self._direct_aggregate_value_is_proven_primitive(
                    expressions[-1],
                    scope,
                    budget,
                    depth=depth + 1,
                    resolving=resolving,
                )
            )
        if node_type == "ConditionalExpression":
            return self._direct_aggregate_value_is_proven_primitive(
                node.get("consequent"),
                scope,
                budget,
                depth=depth + 1,
                resolving=resolving,
            ) and self._direct_aggregate_value_is_proven_primitive(
                node.get("alternate"),
                scope,
                budget,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "LogicalExpression":
            return self._direct_aggregate_value_is_proven_primitive(
                node.get("left"),
                scope,
                budget,
                depth=depth + 1,
                resolving=resolving,
            ) and self._direct_aggregate_value_is_proven_primitive(
                node.get("right"),
                scope,
                budget,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "AssignmentExpression":
            operator = node.get("operator")
            if operator == "=":
                return self._direct_aggregate_value_is_proven_primitive(
                    node.get("right"),
                    scope,
                    budget,
                    depth=depth + 1,
                    resolving=resolving,
                )
            return bool(
                operator
                in {
                    "%=",
                    "&=",
                    "*=",
                    "**=",
                    "+=",
                    "-=",
                    "/=",
                    "<<=",
                    ">>=",
                    ">>>=",
                    "^=",
                    "|=",
                }
                and isinstance(node.get("left"), dict)
                and isinstance(node.get("right"), dict)
            )
        if node_type != "Identifier":
            return False
        name = node.get("name")
        identifier_binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if identifier_binding is None:
            return name in {"Infinity", "NaN", "undefined"}
        binding_id = id(identifier_binding)
        if (
            identifier_binding.kind != "const"
            or identifier_binding.mutable
            or identifier_binding.write_nodes
            or not isinstance(identifier_binding.init, dict)
            or identifier_binding.declaration_start >= self._range_start(node)
            or binding_id in resolving
        ):
            return False
        resolving.add(binding_id)
        try:
            return self._direct_aggregate_value_is_proven_primitive(
                identifier_binding.init,
                identifier_binding.scope,
                budget,
                depth=depth + 1,
                resolving=resolving,
            )
        finally:
            resolving.remove(binding_id)

    def _direct_aggregate_binding_pristine_before(
        self,
        binding: _Binding,
        use_node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        budget: list[int],
        members: dict[str, dict[str, Any]] | tuple[dict[str, Any] | None, ...],
        member_scope: _Scope,
        *,
        allow_object_member_observation: bool = False,
    ) -> bool:
        owner = use_node.get("object")
        if not isinstance(owner, dict):
            return False
        self._ensure_object_owner_reference_index()
        assert self.object_owner_alias_edges is not None
        assert self.object_owner_identifier_uses is not None

        primitive_cache: dict[int, bool] = {}
        pending = [binding]
        seen: set[int] = set()
        while pending:
            if not self._parameter_projection_work_available(budget):
                return False
            current = pending.pop()
            current_id = id(current)
            if current_id in seen:
                continue
            seen.add(current_id)
            alias_edges = self.object_owner_alias_edges.get(current_id, ())
            alias_initializer_ids = {
                id(alias_binding.init)
                for _alias_start, alias_binding in alias_edges
                if isinstance(alias_binding.init, dict)
            }
            for occurrence in self.object_owner_identifier_uses.get(current_id, ()):
                if not self._parameter_projection_work_available(budget):
                    return False
                if id(occurrence) not in self.effect_reachable_node_ids:
                    continue
                parent = self.parents.get(id(occurrence))
                if occurrence is owner:
                    continue
                if (
                    isinstance(parent, dict)
                    and parent.get("type") == "VariableDeclarator"
                    and parent.get("id") is occurrence
                ):
                    continue
                if id(occurrence) in alias_initializer_ids:
                    continue
                if not self._effect_nodes_occur_before(
                    (occurrence,),
                    use_node,
                    scope,
                    frame,
                ):
                    continue
                if (
                    isinstance(parent, dict)
                    and parent.get("type") == "MemberExpression"
                    and parent.get("object") is occurrence
                    and not self._member_is_mutation_target(parent)
                ):
                    selected = self._direct_aggregate_member_value(members, parent)
                    if selected is not None:
                        if allow_object_member_observation:
                            continue
                        if self._member_is_directly_invoked(
                            parent
                        ) or self._direct_aggregate_member_result_has_unsafe_followup(parent):
                            return False
                        selected_id = id(selected)
                        safe = primitive_cache.get(selected_id)
                        if safe is None:
                            selected_scope = self.node_scopes.get(id(selected), member_scope)
                            safe = self._direct_aggregate_value_is_proven_primitive(
                                selected,
                                selected_scope,
                                budget,
                            )
                            primitive_cache[selected_id] = safe
                        if safe:
                            continue
                return False
            pending.extend(alias_binding for _alias_start, alias_binding in alias_edges)
        return True

    @staticmethod
    def _direct_aggregate_array_index(member: dict[str, Any]) -> int | None:
        if not member.get("computed"):
            return None
        prop = member.get("property")
        if not isinstance(prop, dict) or prop.get("type") != "Literal":
            return None
        value = prop.get("value")
        if isinstance(value, bool):
            return None
        if isinstance(value, int):
            return value if 0 <= value < 2**32 - 1 else None
        if isinstance(value, float):
            return (
                int(value)
                if math.isfinite(value) and value.is_integer() and 0 <= value < 2**32 - 1
                else None
            )
        if (
            not isinstance(value, str)
            or len(value) > 10
            or re.fullmatch(r"(?:0|[1-9][0-9]*)", value, flags=re.ASCII) is None
        ):
            return None
        index = int(value)
        return index if index < 2**32 - 1 else None

    def _direct_aggregate_exact_members(
        self,
        initializer: dict[str, Any],
        budget: list[int],
    ) -> dict[str, dict[str, Any]] | tuple[dict[str, Any] | None, ...] | None:
        if initializer.get("type") == "ArrayExpression":
            elements = initializer.get("elements")
            if not isinstance(elements, list):
                return None
            exact_elements: list[dict[str, Any] | None] = []
            for element in elements:
                if not self._parameter_projection_work_available(budget):
                    return None
                if element is None:
                    exact_elements.append(None)
                elif not isinstance(element, dict) or element.get("type") == "SpreadElement":
                    return None
                else:
                    exact_elements.append(element)
            return tuple(exact_elements)
        if initializer.get("type") != "ObjectExpression":
            return None
        properties = initializer.get("properties")
        if not isinstance(properties, list):
            return None
        for _property in properties:
            if not self._parameter_projection_work_available(budget):
                return None
        return self._exact_with_properties(initializer)

    def _direct_aggregate_member_value(
        self,
        members: dict[str, dict[str, Any]] | tuple[dict[str, Any] | None, ...],
        member: dict[str, Any],
    ) -> dict[str, Any] | None:
        if isinstance(members, tuple):
            index = self._direct_aggregate_array_index(member)
            if index is None or index >= len(members):
                return None
            return members[index]
        member_name = self._member_name(member)
        return members.get(member_name) if member_name is not None else None

    def _projected_exact_aggregate_member(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        allow_object_member_observation: bool = False,
    ) -> _ArgumentProjection | None:
        if node.get("type") != "MemberExpression" or depth > _MAX_STATIC_RESOLVE_DEPTH:
            return None
        owner = node.get("object")
        if not isinstance(owner, dict) or owner.get("type") != "Identifier":
            return None
        name = owner.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if binding is None:
            return None
        root = self._direct_aggregate_root_binding(
            binding,
            owner,
            scope,
            frame,
            depth=depth,
            budget=budget,
        )
        if root is None:
            return None
        root_binding, initializer, initializer_scope, initializer_frame = root
        members = self._direct_aggregate_exact_members(initializer, budget)
        if members is None:
            return None
        selected = self._direct_aggregate_member_value(members, node)
        if selected is None or not self._direct_aggregate_binding_pristine_before(
            root_binding,
            node,
            scope,
            frame,
            budget,
            members,
            initializer_scope,
            allow_object_member_observation=allow_object_member_observation,
        ):
            return None
        return (
            _ArgumentProjection(selected, initializer_scope, initializer_frame)
            if isinstance(selected, dict)
            else None
        )

    def _projected_aggregate_member(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        allow_object_member_observation: bool = False,
    ) -> _ArgumentProjection | None:
        projection = self._projected_parameter_array_member(
            node,
            scope,
            frame,
            depth=depth,
            budget=budget,
        )
        if projection is not None:
            return projection
        return self._projected_exact_aggregate_member(
            node,
            scope,
            frame,
            depth=depth,
            budget=budget,
            allow_object_member_observation=allow_object_member_observation,
        )

    def _projected_parameter_array_member(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
    ) -> _ArgumentProjection | None:
        if (
            node.get("type") != "MemberExpression"
            or not node.get("computed")
            or depth > _MAX_STATIC_RESOLVE_DEPTH
        ):
            return None
        owner = node.get("object")
        prop = node.get("property")
        if (
            not isinstance(owner, dict)
            or owner.get("type") != "Identifier"
            or not isinstance(prop, dict)
            or prop.get("type") != "Literal"
        ):
            return None
        index = prop.get("value")
        if isinstance(index, bool) or not isinstance(index, int) or index < 0:
            return None
        name = owner.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if binding is None or binding.kind != "parameter":
            return None
        projection = self._parameter_projection(binding, frame)
        if projection is None:
            return None
        container = self._parameter_projection_container(
            projection.node,
            projection.scope,
            projection.frame,
            expected_type="ArrayExpression",
            depth=depth + 1,
            budget=budget,
            resolving=set(),
        )
        if container is None:
            return None
        container_node, container_scope, container_frame = container
        elements = container_node.get("elements")
        if not isinstance(elements, list) or index >= len(elements):
            return None
        for element in elements:
            if not self._parameter_projection_work_available(budget):
                return None
            if element is not None and (
                not isinstance(element, dict) or element.get("type") == "SpreadElement"
            ):
                return None
        selected = elements[index]
        return (
            _ArgumentProjection(selected, container_scope, container_frame)
            if isinstance(selected, dict)
            else None
        )

    def _argument_is_definitely_undefined(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int = 0,
        resolving: set[int] | None = None,
        local_projections: Mapping[int, _ArgumentProjection] | None = None,
    ) -> bool:
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            return False
        if resolving is None:
            resolving = set()
        node_type = node.get("type")
        if node_type == "UnaryExpression" and node.get("operator") == "void":
            return True
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return bool(
                isinstance(expressions, list)
                and expressions
                and isinstance(expressions[-1], dict)
                and self._argument_is_definitely_undefined(
                    expressions[-1],
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                    local_projections=local_projections,
                )
            )
        if node_type != "Identifier":
            return False
        name = node.get("name")
        if not isinstance(name, str):
            return False
        binding = self._lookup_binding(name, scope)
        if name == "undefined" and binding is None:
            return True
        if binding is not None and binding.kind == "parameter":
            projection = (
                local_projections.get(id(binding)) if local_projections is not None else None
            )
            if projection is None:
                projection = self._parameter_projection(binding, frame)
            return bool(
                projection is not None
                and self._argument_is_definitely_undefined(
                    projection.node,
                    projection.scope,
                    projection.frame,
                    depth=depth + 1,
                    resolving=resolving,
                    local_projections=local_projections,
                )
            )
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or not self._binding_is_stable_at(binding, node, scope)
            or id(binding) in resolving
            or not isinstance(binding.init, dict)
        ):
            return False
        resolving.add(id(binding))
        try:
            return self._argument_is_definitely_undefined(
                binding.init,
                binding.scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
                local_projections=local_projections,
            )
        finally:
            resolving.remove(id(binding))

    def _rooted_callable_attempt_target(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> Any:
        callee = node.get("callee")
        if node.get("type") != "CallExpression":
            return callee
        arguments = node.get("arguments")
        if self._global_object_method(callee, scope) == ("Reflect", "apply"):
            return arguments[0] if isinstance(arguments, list) and arguments else None
        if (
            isinstance(callee, dict)
            and callee.get("type") == "MemberExpression"
            and self._resolved_member_name(callee, scope) in {"call", "apply"}
        ):
            return callee.get("object")
        return callee

    def _rooted_callable_target_may_resolve(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int = 0,
    ) -> bool:
        if not isinstance(node, dict):
            return False
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            return True
        node_type = node.get("type")
        if node_type in {"FunctionExpression", "ArrowFunctionExpression", "ObjectExpression"}:
            return True
        if node_type in {"ChainExpression", "ParenthesizedExpression"}:
            return self._rooted_callable_target_may_resolve(
                node.get("expression"),
                scope,
                depth=depth + 1,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return bool(
                isinstance(expressions, list)
                and expressions
                and self._rooted_callable_target_may_resolve(
                    expressions[-1],
                    scope,
                    depth=depth + 1,
                )
            )
        if node_type == "ConditionalExpression":
            return self._rooted_callable_target_may_resolve(
                node.get("consequent"),
                scope,
                depth=depth + 1,
            ) or self._rooted_callable_target_may_resolve(
                node.get("alternate"),
                scope,
                depth=depth + 1,
            )
        if node_type in {"CallExpression", "NewExpression"}:
            return self._rooted_callable_target_may_resolve(
                self._rooted_callable_attempt_target(node, scope),
                scope,
                depth=depth + 1,
            )
        if node_type == "MemberExpression":
            owner = node.get("object")
            if not isinstance(owner, dict):
                return False
            if owner.get("type") == "Identifier":
                name = owner.get("name")
                return bool(isinstance(name, str) and self._lookup_binding(name, scope) is not None)
            return self._rooted_callable_target_may_resolve(
                owner,
                scope,
                depth=depth + 1,
            )
        if node_type != "Identifier":
            return False
        name = node.get("name")
        return bool(isinstance(name, str) and self._lookup_binding(name, scope) is not None)

    def _rooted_callable_target_is_unreachable(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        if not isinstance(node, dict) or node.get("type") != "Identifier":
            return False
        name = node.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if binding is None or binding.kind not in {"const", "let", "var"}:
            return False
        return not self._static_atob_binding_state_before(
            binding,
            node,
            scope,
            frame,
            resolving=set(),
        ).reachable

    def _collect_rooted_atob_frames(self) -> None:
        frames: list[_AtobInvocationFrame] = []
        frames_by_call: dict[int, list[_AtobInvocationFrame]] = {}
        frame_semantic_keys: dict[int, tuple[Any, ...]] = {}
        calls_by_scope: dict[int, list[dict[str, Any]]] = {}
        for node in self.nodes:
            node_type = node.get("type")
            if node_type not in {
                "CallExpression",
                "ForOfStatement",
                "NewExpression",
                "SpreadElement",
            } or (
                id(node) not in self.effect_reachable_node_ids
                and not (
                    node_type in {"ForOfStatement", "SpreadElement"}
                    and self._atob_consumer_has_reachable_call(node)
                )
            ):
                continue
            scope = self.node_scopes.get(id(node), self.root_scope)
            execution_scope = self._nearest_function_scope(scope)
            calls_by_scope.setdefault(id(execution_scope), []).append(node)
        for calls in calls_by_scope.values():
            calls.sort(key=lambda call: self._effect_position(call, at_end=True))

        pending: deque[tuple[_Scope, _AtobInvocationFrame | None, tuple[Any, ...]]] = deque(
            [(self.root_scope, None, ())]
        )
        known_caller_states: dict[
            tuple[int, tuple[Any, ...]],
            tuple[_Scope, _AtobInvocationFrame | None, tuple[Any, ...]],
        ] = {(id(self.root_scope), ()): (self.root_scope, None, ())}
        queued_caller_states: set[tuple[int, tuple[Any, ...]]] = {(id(self.root_scope), ())}
        seen_states: set[tuple[Any, ...]] = set()
        attempted_calls: set[tuple[int, tuple[Any, ...]]] = set()
        resolved_calls: set[tuple[int, tuple[Any, ...]]] = set()
        attempt_generations: dict[tuple[int, tuple[Any, ...]], int] = {}
        continuation_indices: dict[tuple[int, tuple[Any, ...]], int] = {}
        next_continuation_index: dict[tuple[Any, ...], int] = {}
        resolution_generation = 0
        trace_work = 0
        while pending:
            caller_scope, caller_frame, caller_state_key = pending.popleft()
            caller_key = (id(caller_scope), caller_state_key)
            queued_caller_states.discard(caller_key)
            caller_calls = calls_by_scope.get(id(caller_scope), ())
            continuations_for_state: dict[int, _AtobContinuationTransition] = {}
            for node in caller_calls:
                if caller_frame is not None and not self._frame_executes_node(
                    caller_frame,
                    node,
                ):
                    continue
                scope = self.node_scopes.get(id(node), self.root_scope)
                callee = node.get("callee")
                operation: _AtobContinuationOperation | None = None
                iterator_node: Any = None
                if (
                    node.get("type") == "CallExpression"
                    and isinstance(callee, dict)
                    and callee.get("type") == "MemberExpression"
                ):
                    member_name = self._resolved_member_name(callee, scope)
                    if member_name == "next":
                        operation = "next"
                    elif member_name == "return":
                        operation = "return"
                    elif member_name == "throw":
                        operation = "throw"
                    iterator_node = callee.get("object")
                elif node.get("type") == "SpreadElement":
                    operation = "drain"
                    iterator_node = node.get("argument")
                elif node.get("type") == "ForOfStatement":
                    operation = "drain"
                    iterator_node = node.get("right")
                if operation is None or not isinstance(iterator_node, dict):
                    continue
                projection = self._resolve_atob_iterator_projection(
                    iterator_node,
                    scope,
                    caller_frame,
                )
                if projection is None:
                    continue
                (
                    continuation_target_scope,
                    creation_call,
                    continuation_arguments,
                    iterator_identity,
                    is_async,
                ) = projection
                if operation == "drain" and not self._atob_generator_is_exactly_drainable(
                    continuation_target_scope
                ):
                    continue
                if operation != "drain" and (
                    not self._atob_generator_is_exactly_cursorable(continuation_target_scope)
                    or not self._continuation_consumer_is_single_occurrence(
                        node,
                        self._nearest_function_scope(scope),
                    )
                ):
                    continue
                occurrence_key = (id(node), caller_state_key)
                transition_index = continuation_indices.get(occurrence_key)
                if transition_index is None:
                    if operation == "drain":
                        transition_index = 0
                    else:
                        iterator_state_key = iterator_identity
                        transition_index = next_continuation_index.get(iterator_state_key, 0)
                        next_continuation_index[iterator_state_key] = transition_index + 1
                    continuation_indices[occurrence_key] = transition_index
                continuation = _AtobContinuationTransition(
                    target_scope=continuation_target_scope,
                    creation_call=creation_call,
                    arguments=continuation_arguments,
                    operation=operation,
                    transition_index=transition_index,
                    iterator_identity=iterator_identity,
                    async_iterator=is_async,
                )
                continuations_for_state[id(node)] = continuation
                transition_count = (
                    self._atob_generator_drain_transition_count(continuation.target_scope)
                    if continuation.operation == "drain"
                    else 1
                )
                for transition_ordinal in range(transition_count):
                    transition_key = (
                        id(node),
                        caller_state_key,
                        continuation.iterator_identity,
                        continuation.operation,
                        transition_ordinal,
                    )
                    if transition_key in self.atob_continuation_charged_keys:
                        continue
                    self.atob_continuation_charged_keys.add(transition_key)
                    if not self._consume_atob_continuation_work():
                        self.rooted_atob_frames = []
                        self.rooted_atob_frames_by_call = {}
                        self.atob_frame_semantic_keys = {}
                        return
            for node in caller_calls:
                if caller_frame is not None and not self._frame_executes_node(
                    caller_frame,
                    node,
                ):
                    continue
                scope = self.node_scopes.get(id(node), self.root_scope)
                lexical_capture_frame: _AtobInvocationFrame | None = None
                active_continuation = continuations_for_state.get(id(node))
                reaction_recognized = False
                reaction_invocation: (
                    tuple[_ResolvedCallableTarget, list[_ArgumentProjection]] | None
                ) = None
                if active_continuation is None and node.get("type") == "CallExpression":
                    reaction_recognized, reaction_invocation = (
                        self._resolve_atob_promise_reaction_invocation(
                            node,
                            scope,
                            caller_frame,
                        )
                    )
                    if reaction_recognized and reaction_invocation is None:
                        continue
                target_node = self._rooted_callable_attempt_target(node, scope)
                if (
                    active_continuation is None
                    and reaction_invocation is None
                    and not self._rooted_callable_target_may_resolve(target_node, scope)
                ):
                    continue
                attempt_key = (id(node), caller_state_key)
                if (
                    attempt_key in resolved_calls
                    or attempt_generations.get(attempt_key) == resolution_generation
                ):
                    continue
                attempt_generations[attempt_key] = resolution_generation
                if attempt_key not in attempted_calls:
                    attempted_calls.add(attempt_key)
                    self.atob_callable_attempt_work += 1
                    if not self._consume_degraded_replay_total_work():
                        self.rooted_atob_frames = []
                        self.rooted_atob_frames_by_call = {}
                        self.atob_frame_semantic_keys = {}
                        return
                    if self.atob_callable_attempt_work > _MAX_STATIC_ATOB_CALLABLE_ATTEMPT_WORK:
                        self.atob_callable_attempt_work_limit_hit = True
                        self.rooted_atob_frames = []
                        self.rooted_atob_frames_by_call = {}
                        self.atob_frame_semantic_keys = {}
                        return
                target_scope: _Scope | None
                arguments: list[_ArgumentProjection]
                if active_continuation is not None:
                    target_scope = active_continuation.target_scope
                    arguments = list(active_continuation.arguments)
                elif reaction_invocation is not None:
                    target, arguments = reaction_invocation
                    target_scope = target.execution_scope
                    lexical_capture_frame = target.lexical_capture_frame
                elif node.get("type") == "NewExpression":
                    invocation = self._resolve_constructable_invocation(
                        node,
                        scope,
                        caller_frame,
                    )
                    if invocation is None:
                        continue
                    target, arguments = invocation
                    target_scope = target.execution_scope
                    lexical_capture_frame = target.lexical_capture_frame
                else:
                    ambiguity_before = (
                        self.static_atob_origin_ambiguous,
                        self.static_atob_projection_ambiguous,
                    )
                    invocation = self._resolve_callable_invocation(
                        node,
                        scope,
                        caller_frame,
                    )
                    callee = node.get("callee")
                    if (
                        isinstance(callee, dict)
                        and self._effective_atob_receiver_state(
                            callee,
                            scope,
                            caller_frame,
                            self._implicit_atob_receiver_state(
                                callee,
                                scope,
                                caller_frame,
                            ),
                        )
                        == "invalid"
                    ):
                        (
                            self.static_atob_origin_ambiguous,
                            self.static_atob_projection_ambiguous,
                        ) = ambiguity_before
                    if invocation is None:
                        continue
                    target, arguments = invocation
                    target_scope = target.execution_scope
                    lexical_capture_frame = target.lexical_capture_frame
                if target_scope is None or arguments is None:
                    continue
                call_mode = self._function_scope_call_mode(target_scope)
                if active_continuation is None:
                    trace_work += 1
                    if trace_work > self.atob_trace_work_limit:
                        self.atob_trace_work_limit_hit = True
                        self.atob_call_graph_work_limit_hit = True
                        self.rooted_atob_frames = []
                        self.rooted_atob_frames_by_call = {}
                        self.atob_frame_semantic_keys = {}
                        return
                depth = 1 if caller_frame is None else caller_frame.depth + 1
                if lexical_capture_frame is not None:
                    depth = max(depth, lexical_capture_frame.depth + 1)
                if depth > _MAX_STATIC_RESOLVE_DEPTH:
                    self.execution_graph_depth_cap_hit = True
                    self.atob_call_graph_depth_cap_hit = True
                    self.rooted_atob_frames = []
                    self.rooted_atob_frames_by_call = {}
                    self.atob_frame_semantic_keys = {}
                    return
                node_range = self._node_range(node)
                result_range = (
                    caller_frame.result_expression_range
                    if caller_frame is not None
                    and caller_frame.publishes_return_value
                    and self._node_is_return_value(node, caller_scope)
                    else node_range
                )
                frame = _AtobInvocationFrame(
                    target_scope,
                    caller_frame,
                    node,
                    scope,
                    depth,
                    result_range,
                    node.get("type") == "CallExpression"
                    and call_mode == "sync"
                    and active_continuation is None
                    and not reaction_recognized,
                    lexical_capture_frame,
                    execution_region=(
                        "continuation"
                        if active_continuation is not None
                        else "parameters"
                        if node.get("type") == "CallExpression"
                        and call_mode in {"generator", "async_generator"}
                        else "function"
                    ),
                    execution_node_ids=(
                        self._atob_continuation_execution_node_ids(active_continuation)
                        if active_continuation is not None
                        else None
                    ),
                    continuation_operation=(
                        active_continuation.operation if active_continuation is not None else None
                    ),
                    continuation_transition_index=(
                        active_continuation.transition_index
                        if active_continuation is not None
                        else None
                    ),
                )
                self._populate_frame_parameter_projections(frame, arguments)
                if call_mode == "async" and active_continuation is None:
                    async_execution = self._evaluate_atob_async_frame(frame)
                    frame.execution_region = "async"
                    frame.execution_node_ids = frozenset(async_execution.execution_node_ids)
                    frame.async_completion = async_execution.completion
                    frame.async_completion_projection = async_execution.projection
                call_position = self._effect_position(node, at_end=True)
                initially_mutated = self._atob_was_mutated_before_frame(
                    caller_scope,
                    call_position,
                    caller_frame,
                )
                initially_eval_poisoned = self._direct_eval_poisoned_before_frame(
                    caller_scope,
                    call_position,
                    caller_frame,
                )
                lexical_capture_key = (
                    frame_semantic_keys.get(id(lexical_capture_frame), ())
                    if lexical_capture_frame is not None
                    else ()
                )
                state_key: tuple[Any, ...] = (
                    id(target_scope),
                    tuple(
                        self._projection_identity(projection)
                        for _binding_id, projection in sorted(frame.parameter_projections.items())
                    ),
                    result_range,
                    lexical_capture_key,
                    frame.publishes_return_value,
                    frame.execution_region,
                    frame.parameter_plan_identity,
                    frame.parameter_definitely_abrupt,
                    frame.parameter_abrupt_range,
                    tuple(sorted(frame.execution_node_ids or ())),
                    frame.async_completion,
                    (
                        self._projection_identity(frame.async_completion_projection)
                        if frame.async_completion_projection is not None
                        else ()
                    ),
                    frame.continuation_operation,
                    frame.continuation_transition_index,
                    initially_mutated,
                    initially_eval_poisoned,
                )
                frame_semantic_keys[id(frame)] = state_key
                if not self._consume_degraded_replay_total_work():
                    self.rooted_atob_frames = []
                    self.rooted_atob_frames_by_call = {}
                    self.atob_frame_semantic_keys = {}
                    return
                frames.append(frame)
                frames_by_call.setdefault(id(node), []).append(frame)
                resolved_calls.add(attempt_key)
                self.rooted_atob_frames = frames
                self.rooted_atob_frames_by_call = frames_by_call
                self.atob_frame_semantic_keys = frame_semantic_keys
                if state_key not in seen_states:
                    seen_states.add(state_key)
                    state_caller_key = (id(target_scope), state_key)
                    known_caller_states[state_caller_key] = (
                        target_scope,
                        frame,
                        state_key,
                    )
                resolution_generation += 1
                for state_caller_key, state_caller in known_caller_states.items():
                    if state_caller_key in queued_caller_states:
                        continue
                    queued_caller_states.add(state_caller_key)
                    pending.append(state_caller)
        self.rooted_atob_frames = frames
        self.rooted_atob_frames_by_call = frames_by_call
        self.atob_frame_semantic_keys = frame_semantic_keys

    def _atob_was_mutated_before(
        self,
        execution_scope: _Scope,
        position: _EffectPosition,
        *,
        resolving: set[int] | None = None,
        depth: int = 0,
    ) -> bool:
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return True
        if resolving is None:
            resolving = set()
        cache_key = (id(execution_scope), position)
        if cache_key in self.atob_mutation_query_cache:
            return self.atob_mutation_query_cache[cache_key]
        direct_positions = self.atob_mutation_positions.get(
            id(execution_scope),
            (),
        )
        if bisect_left(direct_positions, position):
            self.atob_mutation_query_cache[cache_key] = True
            return True
        invocation_positions = self.atob_invoked_mutation_positions.get(
            id(execution_scope),
            (),
        )
        if bisect_left(invocation_positions, position):
            self.atob_mutation_query_cache[cache_key] = True
            return True

        if execution_scope is self.root_scope:
            self.atob_mutation_query_cache[cache_key] = False
            return False
        scope_id = id(execution_scope)
        if scope_id in resolving:
            return True
        resolving.add(scope_id)
        try:
            incoming = self.atob_incoming_invocations.get(scope_id, ())
            if incoming:
                result = all(
                    self._atob_was_mutated_before(
                        caller_scope,
                        invocation_position,
                        resolving=resolving,
                        depth=depth + 1,
                    )
                    for caller_scope, invocation_position in incoming
                )
            else:
                parent = execution_scope.parent
                if parent is None:
                    result = False
                else:
                    parent_execution_scope = self._nearest_function_scope(parent)
                    anchor = self.execution_scope_anchors.get(
                        scope_id,
                        (0, 0, 0, 0),
                    )
                    result = self._atob_was_mutated_before(
                        parent_execution_scope,
                        anchor,
                        resolving=resolving,
                        depth=depth + 1,
                    )
            self.atob_mutation_query_cache[cache_key] = result
            return result
        finally:
            resolving.remove(scope_id)

    def _matching_execution_frame(
        self,
        execution_scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> _AtobInvocationFrame | None:
        current = frame
        while current is not None:
            if current.execution_scope is execution_scope:
                return current
            current = current.caller_frame
        return None

    def _matching_frame_graph(
        self,
        execution_scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> _AtobInvocationFrame | None:
        pending = [frame] if frame is not None else []
        seen: set[int] = set()
        while pending:
            current = pending.pop()
            if id(current) in seen:
                continue
            seen.add(id(current))
            if current.execution_scope is execution_scope:
                return current
            if current.caller_frame is not None:
                pending.append(current.caller_frame)
            if current.lexical_capture_frame is not None:
                pending.append(current.lexical_capture_frame)
        return None

    def _frame_executes_node(
        self,
        frame: _AtobInvocationFrame | None,
        node: dict[str, Any],
    ) -> bool:
        if frame is None:
            return True
        node_scope = self.node_scopes.get(id(node), self.root_scope)
        execution_scope = self._nearest_function_scope(node_scope)
        matching = self._matching_frame_graph(execution_scope, frame)
        if matching is None:
            return True
        if matching.execution_region in {"async", "continuation"}:
            return bool(
                matching.execution_node_ids is not None and id(node) in matching.execution_node_ids
            )
        if matching.execution_region == "parameters":
            return id(node) in matching.parameter_execution_node_ids
        if id(node) in matching.parameter_node_ids:
            return id(node) in matching.parameter_execution_node_ids
        if matching.parameter_definitely_abrupt:
            return False
        return True

    def _atob_was_mutated_before_frame(
        self,
        execution_scope: _Scope,
        position: _EffectPosition,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int = 0,
    ) -> bool:
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return True
        matching = self._matching_execution_frame(execution_scope, frame)
        if matching is None:
            return self._atob_was_mutated_before(execution_scope, position)
        if any(
            self._effect_position(node, at_end=True) < position
            and self._frame_executes_node(matching, node)
            for node in self.atob_mutation_nodes_by_scope.get(id(execution_scope), ())
        ):
            return True
        if (
            matching.execution_region == "function"
            and not matching.parameter_definitely_abrupt
            and bisect_left(
                self.atob_invoked_mutation_positions.get(id(execution_scope), ()),
                position,
            )
        ):
            return True
        caller_scope = self._nearest_function_scope(matching.call_scope)
        return self._atob_was_mutated_before_frame(
            caller_scope,
            self._effect_position(matching.call_node, at_end=True),
            matching.caller_frame,
            depth=depth + 1,
        )

    def _direct_eval_poisoned_before_frame(
        self,
        execution_scope: _Scope,
        position: _EffectPosition,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int = 0,
    ) -> bool:
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return True
        matching = self._matching_execution_frame(execution_scope, frame)
        if matching is None:
            return self._direct_eval_poisoned_before(execution_scope, position)
        if any(
            self._effect_position(node, at_end=True) < position
            and self._frame_executes_node(matching, node)
            for node in self.direct_eval_barrier_nodes_by_scope.get(id(execution_scope), ())
        ):
            return True
        caller_scope = self._nearest_function_scope(matching.call_scope)
        return self._direct_eval_poisoned_before_frame(
            caller_scope,
            self._effect_position(matching.call_node, at_end=True),
            matching.caller_frame,
            depth=depth + 1,
        )

    def _ambiguous_atob_property_state(self) -> _AtobGlobalPropertyState:
        self.static_atob_origin_ambiguous = True
        return _AtobGlobalPropertyState(
            "ambiguous",
            present=None,
            writable=None,
            configurable=None,
        )

    def _atob_expression_value_state(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        resolving: set[tuple[int, _EffectPosition, int]],
    ) -> _AtobValueState:
        if not isinstance(node, dict):
            return "ambiguous"
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return "ambiguous"
        capture = self._resolve_atob_intrinsic_capture(
            node,
            scope,
            depth=0,
            budget=[0],
            resolving=set(),
            frame=frame,
        )
        if capture is not None:
            capture_scope, capture_position, capture_frame = capture
            return self._atob_global_property_before_frame(
                self._nearest_function_scope(capture_scope),
                capture_position,
                capture_frame,
                depth=depth + 1,
                resolving=resolving,
            ).value
        if node.get("type") in {
            "ArrayExpression",
            "ArrowFunctionExpression",
            "ClassExpression",
            "FunctionExpression",
            "Literal",
            "NewExpression",
            "ObjectExpression",
            "TemplateLiteral",
        }:
            return "custom"
        return "ambiguous"

    @staticmethod
    def _descriptor_boolean(
        properties: dict[str, dict[str, Any]],
        name: str,
    ) -> bool | None:
        node = properties.get(name)
        if node is None:
            return None
        if node.get("type") != "Literal" or not isinstance(node.get("value"), bool):
            return None
        return bool(node["value"])

    def _apply_atob_assignment(
        self,
        state: _AtobGlobalPropertyState,
        value: _AtobValueState,
        *,
        conditional: bool,
    ) -> _AtobGlobalPropertyState:
        if state.present is True and state.writable is False:
            result = state
        elif state.present is None or state.writable is None:
            result = self._ambiguous_atob_property_state()
        else:
            result = _AtobGlobalPropertyState(
                value,
                present=True,
                writable=True if state.present is False else state.writable,
                configurable=True if state.present is False else state.configurable,
            )
        if not conditional or result == state:
            return result
        return self._ambiguous_atob_property_state()

    def _apply_atob_descriptor(
        self,
        state: _AtobGlobalPropertyState,
        descriptor: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        conditional: bool,
        depth: int,
        resolving: set[tuple[int, _EffectPosition, int]],
    ) -> _AtobGlobalPropertyState:
        properties = self._exact_with_properties(descriptor)
        if properties is None:
            return self._ambiguous_atob_property_state()
        if "get" in properties or "set" in properties:
            next_state = _AtobGlobalPropertyState(
                "custom",
                present=True,
                writable=None,
                configurable=(
                    self._descriptor_boolean(properties, "configurable")
                    if "configurable" in properties
                    else state.configurable
                    if state.present is True
                    else False
                ),
            )
        else:
            value = (
                self._atob_expression_value_state(
                    properties["value"],
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
                if "value" in properties
                else state.value
                if state.present is True
                else "custom"
            )
            writable = (
                self._descriptor_boolean(properties, "writable")
                if "writable" in properties
                else state.writable
                if state.present is True
                else False
            )
            configurable = (
                self._descriptor_boolean(properties, "configurable")
                if "configurable" in properties
                else state.configurable
                if state.present is True
                else False
            )
            if (
                writable is None
                or configurable is None
                or state.configurable is None
                or state.present is None
            ):
                return self._ambiguous_atob_property_state()
            if state.present is True and state.configurable is False:
                if configurable or state.writable is False and writable:
                    return self._ambiguous_atob_property_state()
                if state.writable is False and "value" in properties and value != state.value:
                    return self._ambiguous_atob_property_state()
            next_state = _AtobGlobalPropertyState(
                value,
                present=True,
                writable=writable,
                configurable=configurable,
            )
        if not conditional or next_state == state:
            return next_state
        return self._ambiguous_atob_property_state()

    def _apply_direct_atob_state_effect(
        self,
        state: _AtobGlobalPropertyState,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        resolving: set[tuple[int, _EffectPosition, int]],
    ) -> _AtobGlobalPropertyState:
        node_type = node.get("type")
        conditional = self._node_execution_is_conditional(node, scope)
        if node_type == "AssignmentExpression":
            target = node.get("left")
            if (
                isinstance(target, dict)
                and target.get("type") == "MemberExpression"
                and self._resolved_member_name(target, scope) is None
            ):
                return self._ambiguous_atob_property_state()
            value = (
                self._atob_expression_value_state(
                    node.get("right"),
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
                if node.get("operator") == "="
                else "custom"
            )
            return self._apply_atob_assignment(
                state,
                value,
                conditional=conditional,
            )
        if node_type == "UpdateExpression":
            return self._apply_atob_assignment(
                state,
                "custom",
                conditional=conditional,
            )
        if node_type == "UnaryExpression" and node.get("operator") == "delete":
            if state.configurable is False:
                next_state = state
            elif state.configurable is True:
                next_state = _AtobGlobalPropertyState(
                    "custom",
                    present=False,
                    writable=True,
                    configurable=True,
                )
            else:
                next_state = self._ambiguous_atob_property_state()
            if not conditional or next_state == state:
                return next_state
            return self._ambiguous_atob_property_state()
        if node_type != "CallExpression":
            return state

        eval_analysis = self._eval_call_analysis(node, scope)
        if eval_analysis is not None:
            resolution, analysis = eval_analysis
            global_effect, _local_barrier = self._eval_atob_effects(
                resolution,
                analysis,
                scope,
            )
            if not global_effect:
                return state
            if (
                analysis.kind in {"unresolved", "limit_exhausted"}
                or analysis.has_unknown_effects
                or analysis.possible_global_member_writes
                or analysis.possible_bare_writes
            ):
                return self._ambiguous_atob_property_state()
            return self._apply_atob_assignment(
                state,
                "custom",
                conditional=conditional,
            )

        method = self._global_object_method(node.get("callee"), scope)
        arguments = node.get("arguments")
        if method is None or not isinstance(arguments, list):
            return self._ambiguous_atob_property_state()
        owner, operation = method
        if not arguments or not self._is_global_host(arguments[0], scope):
            return state
        if (owner, operation) == ("Reflect", "set"):
            if len(arguments) < 3:
                return self._ambiguous_atob_property_state()
            property_name = self._literal_string(arguments[1])
            if property_name is None:
                return self._ambiguous_atob_property_state()
            if property_name != "atob":
                return state
            value = self._atob_expression_value_state(
                arguments[2],
                scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
            return self._apply_atob_assignment(
                state,
                value,
                conditional=conditional,
            )
        if (owner, operation) == ("Object", "defineProperty"):
            if len(arguments) < 3:
                return self._ambiguous_atob_property_state()
            property_name = self._literal_string(arguments[1])
            if property_name is None:
                return self._ambiguous_atob_property_state()
            if property_name != "atob":
                return state
            return self._apply_atob_descriptor(
                state,
                arguments[2],
                scope,
                frame,
                conditional=conditional,
                depth=depth + 1,
                resolving=resolving,
            )
        if (owner, operation) == ("Object", "defineProperties"):
            if len(arguments) < 2:
                return self._ambiguous_atob_property_state()
            descriptors = self._exact_with_properties(arguments[1])
            if descriptors is None:
                return self._ambiguous_atob_property_state()
            descriptor = descriptors.get("atob")
            if descriptor is None:
                return state
            return self._apply_atob_descriptor(
                state,
                descriptor,
                scope,
                frame,
                conditional=conditional,
                depth=depth + 1,
                resolving=resolving,
            )
        if (owner, operation) == ("Object", "assign"):
            next_state = state
            for source in arguments[1:]:
                properties = self._exact_with_properties(source)
                if properties is None:
                    return self._ambiguous_atob_property_state()
                value_node = properties.get("atob")
                if value_node is None:
                    continue
                value = self._atob_expression_value_state(
                    value_node,
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
                next_state = self._apply_atob_assignment(
                    next_state,
                    value,
                    conditional=False,
                )
            if not conditional or next_state == state:
                return next_state
            return self._ambiguous_atob_property_state()
        return self._ambiguous_atob_property_state()

    def _atob_global_property_before_frame(
        self,
        execution_scope: _Scope,
        position: _EffectPosition,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int = 0,
        resolving: set[tuple[int, _EffectPosition, int]] | None = None,
    ) -> _AtobGlobalPropertyState:
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return self._ambiguous_atob_property_state()
        key = (id(execution_scope), position, id(frame))
        cached = self.atob_state_query_cache.get(key)
        if cached is not None:
            return cached
        if resolving is None:
            resolving = set()
        if key in resolving:
            self.execution_graph_depth_cap_hit = True
            return self._ambiguous_atob_property_state()
        resolving.add(key)
        try:
            matching = self._matching_execution_frame(execution_scope, frame)
            if execution_scope is self.root_scope:
                state = _AtobGlobalPropertyState("native")
                active_frame = None
            elif matching is not None:
                caller_scope = self._nearest_function_scope(matching.call_scope)
                state = self._atob_global_property_before_frame(
                    caller_scope,
                    self._effect_position(matching.call_node, at_end=True),
                    matching.caller_frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
                active_frame = matching
            else:
                state = (
                    _AtobGlobalPropertyState("custom")
                    if self._atob_was_mutated_before(execution_scope, position)
                    else _AtobGlobalPropertyState("native")
                )
                active_frame = frame

            for event in self.atob_state_event_nodes_by_scope.get(
                id(execution_scope),
                (),
            ):
                event_position = self._effect_position(event, at_end=True)
                if event_position >= position:
                    break
                if active_frame is not None and not self._frame_executes_node(
                    active_frame,
                    event,
                ):
                    continue
                event_scope = self.node_scopes.get(id(event), self.root_scope)
                event_type = event.get("type")
                if event_type in {
                    "AssignmentExpression",
                    "UpdateExpression",
                    "UnaryExpression",
                } or self._call_mutates_global_atob(event, event_scope):
                    state = self._apply_direct_atob_state_effect(
                        state,
                        event,
                        event_scope,
                        active_frame,
                        depth=depth + 1,
                        resolving=resolving,
                    )
                    continue
                matching_frames = [
                    candidate
                    for candidate in self.rooted_atob_frames_by_call.get(id(event), ())
                    if candidate.caller_frame is active_frame
                    and id(candidate.execution_scope) in self.atob_mutating_scope_ids
                ]
                if not matching_frames:
                    state = self._ambiguous_atob_property_state()
                    continue
                child_states = {
                    self._atob_global_property_before_frame(
                        candidate.execution_scope,
                        (2**63 - 1, 2**63 - 1, 2**63 - 1, 2**63 - 1),
                        candidate,
                        depth=depth + 1,
                        resolving=resolving,
                    )
                    for candidate in matching_frames
                }
                if len(child_states) != 1:
                    state = self._ambiguous_atob_property_state()
                else:
                    state = child_states.pop()
            self.atob_state_query_cache[key] = state
            return state
        finally:
            resolving.remove(key)

    def _atob_intrinsic_is_active(
        self,
        callee: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None = None,
    ) -> bool:
        callee_scope = (
            self.node_scopes.get(id(callee), scope) if isinstance(callee, dict) else scope
        )
        capture = self._resolve_atob_intrinsic_capture(
            callee,
            callee_scope,
            depth=0,
            budget=[0],
            resolving=set(),
            frame=frame,
            allow_array_member_snapshot=True,
        )
        if capture is None:
            return False

        capture_scope, capture_position, capture_frame = capture
        execution_scope = self._nearest_function_scope(capture_scope)
        return (
            self._atob_global_property_before_frame(
                execution_scope,
                capture_position,
                capture_frame,
            ).value
            == "native"
        )

    def _resolve_static_atob_object_identity(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> _StaticAtobObjectIdentity | None:
        if not isinstance(node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._resolve_static_atob_object_identity(
                node.get("expression"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            if not isinstance(expressions, list) or not expressions:
                return None
            return self._resolve_static_atob_object_identity(
                expressions[-1],
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "ObjectExpression":
            return _StaticAtobObjectIdentity(
                node,
                self.node_scopes.get(id(node), scope),
                frame,
            )
        if node_type != "Identifier":
            return None
        name = node.get("name")
        if not isinstance(name, str):
            return None
        binding = self._lookup_binding(name, scope)
        if binding is not None and binding.kind == "parameter":
            projection = self._parameter_projection(binding, frame)
            if projection is None:
                return None
            return self._resolve_static_atob_object_identity(
                projection.node,
                projection.scope,
                projection.frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or not isinstance(binding.init, dict)
            or not self._binding_is_stable_at_frame(binding, node, scope, frame)
            or id(binding) in resolving
        ):
            return None
        resolving.add(id(binding))
        try:
            binding_execution_scope = self._nearest_function_scope(binding.scope)
            binding_frame = (
                None
                if binding_execution_scope is self.root_scope
                else self._matching_frame_graph(binding_execution_scope, frame)
            )
            return self._resolve_static_atob_object_identity(
                binding.init,
                binding.scope,
                binding_frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    def _static_atob_value_bound_receivers(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        value_state: _AtobValueState,
        *,
        depth: int = 0,
        resolving: set[int] | None = None,
    ) -> _AtobBoundReceiverAlternatives:
        if resolving is None:
            resolving = set()
        if not isinstance(node, dict) or depth > _MAX_STATIC_RESOLVE_DEPTH:
            return _ATOB_UNKNOWN_BOUND_RECEIVERS
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._static_atob_value_bound_receivers(
                node.get("expression"),
                scope,
                frame,
                value_state,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return (
                self._static_atob_value_bound_receivers(
                    expressions[-1],
                    scope,
                    frame,
                    value_state,
                    depth=depth + 1,
                    resolving=resolving,
                )
                if isinstance(expressions, list) and expressions
                else _ATOB_UNKNOWN_BOUND_RECEIVERS
            )
        if node_type == "CallExpression" and value_state == "native":
            callee = node.get("callee")
            arguments = node.get("arguments")
            if (
                isinstance(callee, dict)
                and callee.get("type") == "MemberExpression"
                and self._resolved_member_name(callee, scope) == "bind"
                and isinstance(arguments, list)
                and not any(
                    isinstance(argument, dict) and argument.get("type") == "SpreadElement"
                    for argument in arguments
                )
            ):
                receiver_state = (
                    "valid"
                    if not arguments
                    else self._atob_receiver_state(arguments[0], scope, frame)
                )
                return (
                    _ATOB_UNKNOWN_BOUND_RECEIVERS
                    if receiver_state == "ambiguous"
                    else frozenset({receiver_state})
                )
            return _ATOB_UNKNOWN_BOUND_RECEIVERS
        if node_type == "Identifier":
            name = node.get("name")
            binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
            if binding is None:
                return (
                    _ATOB_UNBOUND_RECEIVER
                    if name == "atob" and value_state == "native"
                    else _ATOB_UNKNOWN_BOUND_RECEIVERS
                )
            if binding.kind == "parameter":
                projection = self._parameter_projection(binding, frame)
                return (
                    self._static_atob_value_bound_receivers(
                        projection.node,
                        projection.scope,
                        projection.frame,
                        value_state,
                        depth=depth + 1,
                        resolving=resolving,
                    )
                    if projection is not None
                    else _ATOB_UNKNOWN_BOUND_RECEIVERS
                )
            if binding.kind not in {"const", "let", "var"}:
                return _ATOB_UNKNOWN_BOUND_RECEIVERS
            state = self._static_atob_binding_state_before(
                binding,
                node,
                scope,
                frame,
                resolving=resolving,
            )
            return (
                state.bound_receivers
                if state.reachable and state.value == "native"
                else _ATOB_UNKNOWN_BOUND_RECEIVERS
            )
        if node_type == "MemberExpression":
            return (
                _ATOB_UNBOUND_RECEIVER
                if value_state == "native" and self._is_global_atob_target(node, scope)
                else _ATOB_UNKNOWN_BOUND_RECEIVERS
            )
        if node_type in {
            "ArrayExpression",
            "ArrowFunctionExpression",
            "ClassExpression",
            "FunctionExpression",
            "Literal",
            "NewExpression",
            "ObjectExpression",
            "TemplateLiteral",
        }:
            return _ATOB_UNBOUND_RECEIVER
        return _ATOB_UNKNOWN_BOUND_RECEIVERS

    def _static_atob_object_value(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> tuple[
        _AtobValueState,
        tuple[_Scope, _EffectPosition, _AtobInvocationFrame | None] | None,
        _AtobBoundReceiverAlternatives,
    ]:
        if not isinstance(node, dict):
            return "ambiguous", None, _ATOB_UNKNOWN_BOUND_RECEIVERS
        capture = self._resolve_atob_intrinsic_capture(
            node,
            scope,
            depth=0,
            budget=[0],
            resolving=set(),
            frame=frame,
        )
        if capture is not None:
            capture_scope, capture_position, capture_frame = capture
            value = self._atob_global_property_before_frame(
                self._nearest_function_scope(capture_scope),
                capture_position,
                capture_frame,
            ).value
            return (
                value,
                capture if value == "native" else None,
                self._static_atob_value_bound_receivers(
                    node,
                    scope,
                    frame,
                    value,
                ),
            )
        if node.get("type") in {
            "ArrayExpression",
            "ArrowFunctionExpression",
            "ClassExpression",
            "FunctionExpression",
            "Literal",
            "NewExpression",
            "ObjectExpression",
            "TemplateLiteral",
        }:
            return "custom", None, _ATOB_UNBOUND_RECEIVER
        return "ambiguous", None, _ATOB_UNKNOWN_BOUND_RECEIVERS

    def _initial_static_atob_object_state(
        self,
        identity: _StaticAtobObjectIdentity,
        member_name: str,
    ) -> _StaticAtobObjectState:
        properties = identity.allocation.get("properties")
        if not isinstance(properties, list):
            return self._ambiguous_static_atob_object_state(
                _StaticAtobObjectState(
                    _AtobGlobalPropertyState("custom", present=False),
                )
            )
        selected: dict[str, Any] | None = None
        for prop in properties:
            if not isinstance(prop, dict) or prop.get("type") != "Property":
                return self._ambiguous_static_atob_object_state(
                    _StaticAtobObjectState(
                        _AtobGlobalPropertyState("custom", present=False),
                    )
                )
            prop_scope = self.node_scopes.get(id(prop), identity.scope)
            property_name = self._resolved_object_property_name(
                prop,
                prop_scope,
                depth=0,
                budget=[0],
                resolving=set(),
            )
            if property_name is None:
                return self._ambiguous_static_atob_object_state(
                    _StaticAtobObjectState(
                        _AtobGlobalPropertyState("custom", present=None),
                    )
                )
            if property_name == member_name:
                selected = prop
        if selected is None:
            return _StaticAtobObjectState(
                _AtobGlobalPropertyState(
                    "custom",
                    present=False,
                    writable=True,
                    configurable=True,
                )
            )
        if selected.get("kind", "init") not in {"init", "method"}:
            return _StaticAtobObjectState(
                _AtobGlobalPropertyState(
                    "custom",
                    present=True,
                    writable=None,
                    configurable=True,
                )
            )
        value_node = selected.get("value")
        value_scope = self.node_scopes.get(id(value_node), identity.scope)
        value, capture, bound_receivers = self._static_atob_object_value(
            value_node,
            value_scope,
            identity.frame,
        )
        return _StaticAtobObjectState(
            _AtobGlobalPropertyState(
                value,
                present=True,
                writable=True,
                configurable=True,
            ),
            capture if value == "native" else None,
            bound_receivers,
        )

    def _ambiguous_static_atob_object_state(
        self,
        state: _StaticAtobObjectState,
        *,
        bound_receivers: _AtobBoundReceiverAlternatives = _ATOB_UNKNOWN_BOUND_RECEIVERS,
    ) -> _StaticAtobObjectState:
        self.static_atob_projection_ambiguous = True
        return _StaticAtobObjectState(
            _AtobGlobalPropertyState(
                "ambiguous",
                present=None,
                writable=state.property.writable,
                configurable=state.property.configurable,
            ),
            bound_receivers=bound_receivers,
        )

    def _conditional_static_atob_object_state(
        self,
        before: _StaticAtobObjectState,
        after: _StaticAtobObjectState,
        *,
        conditional: bool,
    ) -> _StaticAtobObjectState:
        if not conditional or before == after:
            return after
        bound_receivers = self._join_atob_bound_receivers(
            before.bound_receivers,
            after.bound_receivers,
        )
        if (
            before.property.present is True
            and after.property.present is True
            and before.property.value == "native"
            and after.property.value == "native"
        ):
            return _StaticAtobObjectState(
                _AtobGlobalPropertyState(
                    "native",
                    present=True,
                    writable=(
                        before.property.writable
                        if before.property.writable == after.property.writable
                        else None
                    ),
                    configurable=(
                        before.property.configurable
                        if before.property.configurable == after.property.configurable
                        else None
                    ),
                ),
                before.capture if before.capture is not None else after.capture,
                bound_receivers,
            )
        return self._ambiguous_static_atob_object_state(
            before,
            bound_receivers=bound_receivers,
        )

    def _static_atob_object_target_matches(
        self,
        target: Any,
        identity: _StaticAtobObjectIdentity,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        resolved = self._resolve_static_atob_object_identity(
            target,
            scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        return bool(resolved is not None and resolved.allocation is identity.allocation)

    def _assign_static_atob_object_property(
        self,
        state: _StaticAtobObjectState,
        value_node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        conditional: bool,
    ) -> _StaticAtobObjectState:
        if state.property.present is None or state.property.writable is None:
            return self._ambiguous_static_atob_object_state(state)
        if state.property.present is True and state.property.writable is False:
            return state
        value, capture, bound_receivers = self._static_atob_object_value(
            value_node,
            scope,
            frame,
        )
        after = _StaticAtobObjectState(
            _AtobGlobalPropertyState(
                value,
                present=True,
                writable=(True if state.property.present is False else state.property.writable),
                configurable=(
                    True if state.property.present is False else state.property.configurable
                ),
            ),
            capture if value == "native" else None,
            bound_receivers,
        )
        return self._conditional_static_atob_object_state(
            state,
            after,
            conditional=conditional,
        )

    def _apply_static_atob_object_descriptor(
        self,
        state: _StaticAtobObjectState,
        descriptor: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        conditional: bool,
    ) -> _StaticAtobObjectState:
        properties = self._exact_with_properties(descriptor)
        if properties is None:
            return self._ambiguous_static_atob_object_state(state)
        if "get" in properties or "set" in properties:
            after = _StaticAtobObjectState(
                _AtobGlobalPropertyState(
                    "custom",
                    present=True,
                    writable=None,
                    configurable=(
                        self._descriptor_boolean(properties, "configurable")
                        if "configurable" in properties
                        else (
                            state.property.configurable if state.property.present is True else False
                        )
                    ),
                ),
                bound_receivers=_ATOB_UNKNOWN_BOUND_RECEIVERS,
            )
            return self._conditional_static_atob_object_state(
                state,
                after,
                conditional=conditional,
            )
        value = state.property.value
        capture = state.capture
        bound_receivers = state.bound_receivers
        if "value" in properties:
            value, capture, bound_receivers = self._static_atob_object_value(
                properties["value"],
                scope,
                frame,
            )
        writable = (
            self._descriptor_boolean(properties, "writable")
            if "writable" in properties
            else state.property.writable
            if state.property.present is True
            else False
        )
        configurable = (
            self._descriptor_boolean(properties, "configurable")
            if "configurable" in properties
            else state.property.configurable
            if state.property.present is True
            else False
        )
        if writable is None or configurable is None:
            return self._ambiguous_static_atob_object_state(state)
        if state.property.present is True and state.property.configurable is False:
            if configurable or state.property.writable is False and writable:
                return state
            if (
                state.property.writable is False
                and "value" in properties
                and value != state.property.value
            ):
                return state
        after = _StaticAtobObjectState(
            _AtobGlobalPropertyState(
                value,
                present=True,
                writable=writable,
                configurable=configurable,
            ),
            capture if value == "native" else None,
            bound_receivers,
        )
        return self._conditional_static_atob_object_state(
            state,
            after,
            conditional=conditional,
        )

    def _apply_static_atob_object_member_effect(
        self,
        state: _StaticAtobObjectState,
        key: str | None,
        member_name: str,
        operation: Literal["assign", "delete", "update"],
        value_node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        conditional: bool,
    ) -> _StaticAtobObjectState:
        if key is None:
            if operation == "assign":
                value, capture, assigned_bound_receivers = self._static_atob_object_value(
                    value_node,
                    scope,
                    frame,
                )
                possible_state = _StaticAtobObjectState(
                    _AtobGlobalPropertyState(
                        value,
                        present=True,
                        writable=state.property.writable,
                        configurable=state.property.configurable,
                    ),
                    capture if value == "native" else None,
                    assigned_bound_receivers,
                )
                return self._conditional_static_atob_object_state(
                    state,
                    possible_state,
                    conditional=True,
                )
            return self._ambiguous_static_atob_object_state(state)
        if key != member_name:
            return state
        if operation == "assign":
            return self._assign_static_atob_object_property(
                state,
                value_node,
                scope,
                frame,
                conditional=conditional,
            )
        if operation == "delete":
            if state.property.configurable is False:
                return state
            if state.property.configurable is None:
                return self._ambiguous_static_atob_object_state(state)
            after = _StaticAtobObjectState(
                _AtobGlobalPropertyState(
                    "custom",
                    present=False,
                    writable=True,
                    configurable=True,
                )
            )
            return self._conditional_static_atob_object_state(
                state,
                after,
                conditional=conditional,
            )
        return self._ambiguous_static_atob_object_state(state)

    def _apply_static_atob_object_effect(
        self,
        state: _StaticAtobObjectState,
        node: dict[str, Any],
        identity: _StaticAtobObjectIdentity,
        member_name: str,
        frame: _AtobInvocationFrame | None,
    ) -> _StaticAtobObjectState:
        scope = self.node_scopes.get(id(node), self.root_scope)
        conditional = self._node_execution_is_conditional(node, scope)
        node_type = node.get("type")
        if node_type in {"AssignmentExpression", "UpdateExpression"}:
            target = (
                node.get("left") if node_type == "AssignmentExpression" else node.get("argument")
            )
            if (
                not isinstance(target, dict)
                or target.get("type") != "MemberExpression"
                or not self._static_atob_object_target_matches(
                    target.get("object"),
                    identity,
                    scope,
                    frame,
                )
            ):
                return state
            return self._apply_static_atob_object_member_effect(
                state,
                self._resolved_member_name(target, scope),
                member_name,
                (
                    "assign"
                    if node_type == "AssignmentExpression" and node.get("operator") == "="
                    else "update"
                ),
                node.get("right"),
                scope,
                frame,
                conditional=conditional,
            )
        if node_type == "UnaryExpression" and node.get("operator") == "delete":
            target = node.get("argument")
            if (
                not isinstance(target, dict)
                or target.get("type") != "MemberExpression"
                or not self._static_atob_object_target_matches(
                    target.get("object"),
                    identity,
                    scope,
                    frame,
                )
            ):
                return state
            return self._apply_static_atob_object_member_effect(
                state,
                self._resolved_member_name(target, scope),
                member_name,
                "delete",
                None,
                scope,
                frame,
                conditional=conditional,
            )
        if node_type != "CallExpression":
            return state
        arguments = node.get("arguments")
        callee = node.get("callee")
        if not isinstance(arguments, list) or not isinstance(callee, dict):
            return state
        method = self._global_object_method(callee, scope)
        if method == ("Reflect", "set"):
            if len(arguments) < 3 or not self._static_atob_object_target_matches(
                arguments[0],
                identity,
                scope,
                frame,
            ):
                return state
            return self._apply_static_atob_object_member_effect(
                state,
                self._static_atob_array_property_key(arguments[1], scope),
                member_name,
                "assign",
                arguments[2],
                scope,
                frame,
                conditional=conditional,
            )
        if method == ("Object", "defineProperty"):
            if len(arguments) < 3 or not self._static_atob_object_target_matches(
                arguments[0],
                identity,
                scope,
                frame,
            ):
                return state
            key = self._static_atob_array_property_key(arguments[1], scope)
            if key is None:
                return self._ambiguous_static_atob_object_state(state)
            if key != member_name:
                return state
            return self._apply_static_atob_object_descriptor(
                state,
                arguments[2],
                scope,
                frame,
                conditional=conditional,
            )
        if method == ("Object", "assign"):
            if not arguments or not self._static_atob_object_target_matches(
                arguments[0],
                identity,
                scope,
                frame,
            ):
                return state
            current = state
            for source in arguments[1:]:
                properties = self._exact_with_properties(source)
                if properties is None:
                    return self._ambiguous_static_atob_object_state(current)
                for key, value_node in properties.items():
                    current = self._apply_static_atob_object_member_effect(
                        current,
                        key,
                        member_name,
                        "assign",
                        value_node,
                        scope,
                        frame,
                        conditional=conditional,
                    )
            return current
        return state

    def _static_atob_object_state_before(
        self,
        identity: _StaticAtobObjectIdentity,
        member_name: str,
        use_node: dict[str, Any],
        use_scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> _StaticAtobObjectState:
        cache_key = (
            id(identity.allocation),
            member_name,
            id(use_node),
            self._atob_frame_state_key(frame),
        )
        cached = self.static_atob_object_state_cache.get(cache_key)
        if cached is not None:
            return cached
        state = self._initial_static_atob_object_state(identity, member_name)
        allocation_scope = self._nearest_function_scope(identity.scope)
        allocation_position = self._effect_position(identity.allocation, at_end=True)
        use_execution_scope = self._nearest_function_scope(use_scope)
        use_position = self._effect_position(use_node, at_end=False)
        effects: list[dict[str, Any]] = []
        for candidate in self.nodes:
            if id(candidate) not in self.effect_reachable_node_ids or candidate.get("type") not in {
                "AssignmentExpression",
                "CallExpression",
                "UnaryExpression",
                "UpdateExpression",
            }:
                continue
            candidate_scope = self.node_scopes.get(id(candidate), self.root_scope)
            candidate_execution_scope = self._nearest_function_scope(candidate_scope)
            candidate_frame = (
                frame
                if candidate_execution_scope is use_execution_scope
                else self._matching_frame_graph(candidate_execution_scope, frame)
            )
            if candidate_frame is not None and not self._frame_executes_node(
                candidate_frame,
                candidate,
            ):
                continue
            candidate_position = self._effect_position(candidate, at_end=True)
            if candidate_execution_scope is use_execution_scope:
                if candidate_position >= use_position:
                    continue
                if (
                    candidate_execution_scope is allocation_scope
                    and candidate_position <= allocation_position
                ):
                    continue
            elif not self._effect_nodes_occur_before(
                (candidate,),
                use_node,
                use_scope,
                frame,
            ):
                continue
            effects.append(candidate)
        effects.sort(
            key=lambda candidate: (
                0
                if self._nearest_function_scope(
                    self.node_scopes.get(id(candidate), self.root_scope)
                )
                is allocation_scope
                else 1,
                self._effect_position(candidate, at_end=True),
            )
        )
        for effect in effects:
            effect_scope = self.node_scopes.get(id(effect), self.root_scope)
            effect_execution_scope = self._nearest_function_scope(effect_scope)
            effect_frame = (
                frame
                if effect_execution_scope is use_execution_scope
                else self._matching_frame_graph(effect_execution_scope, frame)
            )
            state = self._apply_static_atob_object_effect(
                state,
                effect,
                identity,
                member_name,
                effect_frame,
            )
        self.static_atob_object_state_cache[cache_key] = state
        return state

    def _resolve_static_atob_object_member_capture(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> tuple[_Scope, _EffectPosition, _AtobInvocationFrame | None] | None:
        if node.get("type") != "MemberExpression":
            return None
        member_name = self._resolved_member_name(node, scope)
        if member_name is None:
            return None
        identity = self._resolve_static_atob_object_identity(
            node.get("object"),
            scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if identity is None:
            return None
        state = self._static_atob_object_state_before(
            identity,
            member_name,
            node,
            scope,
            frame,
        )
        return (
            state.capture
            if state.property.present is True and state.property.value == "native"
            else None
        )

    @staticmethod
    def _array_integrity_rank(
        integrity: Literal["mutable", "nonextensible", "sealed", "frozen"],
    ) -> int:
        return {
            "mutable": 0,
            "nonextensible": 1,
            "sealed": 2,
            "frozen": 3,
        }[integrity]

    def _resolve_static_atob_array_identity(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> _StaticAtobArrayIdentity | None:
        if not isinstance(node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
        }:
            return self._resolve_static_atob_array_identity(
                node.get("expression"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            if not isinstance(expressions, list) or not expressions:
                return None
            return self._resolve_static_atob_array_identity(
                expressions[-1],
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "ArrayExpression":
            return _StaticAtobArrayIdentity(
                node,
                self.node_scopes.get(id(node), scope),
                frame,
            )
        if node_type == "CallExpression":
            callee = node.get("callee")
            arguments = node.get("arguments")
            method = self._global_object_method(callee, scope) if isinstance(callee, dict) else None
            integrity_by_method: dict[
                tuple[str, str],
                Literal["nonextensible", "sealed", "frozen"],
            ] = {
                ("Object", "freeze"): "frozen",
                ("Object", "preventExtensions"): "nonextensible",
                ("Object", "seal"): "sealed",
            }
            integrity = integrity_by_method.get(method) if method is not None else None
            if integrity is None or not isinstance(arguments, list) or len(arguments) != 1:
                return None
            resolved = self._resolve_static_atob_array_identity(
                arguments[0],
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
            if resolved is None:
                return None
            return _StaticAtobArrayIdentity(
                resolved.allocation,
                resolved.scope,
                resolved.frame,
                integrity=(
                    integrity
                    if self._array_integrity_rank(integrity)
                    > self._array_integrity_rank(resolved.integrity)
                    else resolved.integrity
                ),
            )
        if node_type != "Identifier":
            return None
        name = node.get("name")
        if not isinstance(name, str):
            return None
        binding = self._lookup_binding(name, scope)
        if binding is not None and binding.kind == "parameter":
            projection = self._parameter_projection(binding, frame)
            if projection is None:
                return None
            return self._resolve_static_atob_array_identity(
                projection.node,
                projection.scope,
                projection.frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or not isinstance(binding.init, dict)
            or not self._binding_is_stable_at_frame(binding, node, scope, frame)
            or id(binding) in resolving
        ):
            return None
        resolving.add(id(binding))
        try:
            binding_execution_scope = self._nearest_function_scope(binding.scope)
            binding_frame = (
                None
                if binding_execution_scope is self.root_scope
                else self._matching_frame_graph(binding_execution_scope, frame)
            )
            return self._resolve_static_atob_array_identity(
                binding.init,
                binding.scope,
                binding_frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    def _static_atob_array_value(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> tuple[
        _AtobValueState,
        tuple[_Scope, _EffectPosition, _AtobInvocationFrame | None] | None,
        _AtobBoundReceiverAlternatives,
    ]:
        if not isinstance(node, dict):
            return "ambiguous", None, _ATOB_UNKNOWN_BOUND_RECEIVERS
        capture = self._resolve_atob_intrinsic_capture(
            node,
            scope,
            depth=0,
            budget=[0],
            resolving=set(),
            frame=frame,
        )
        if capture is not None:
            capture_scope, capture_position, capture_frame = capture
            value = self._atob_global_property_before_frame(
                self._nearest_function_scope(capture_scope),
                capture_position,
                capture_frame,
            ).value
            return (
                value,
                capture if value == "native" else None,
                self._static_atob_value_bound_receivers(
                    node,
                    scope,
                    frame,
                    value,
                ),
            )
        if node.get("type") in {
            "ArrayExpression",
            "ArrowFunctionExpression",
            "ClassExpression",
            "FunctionExpression",
            "Literal",
            "NewExpression",
            "ObjectExpression",
            "TemplateLiteral",
        }:
            return "custom", None, _ATOB_UNBOUND_RECEIVER
        return "ambiguous", None, _ATOB_UNKNOWN_BOUND_RECEIVERS

    def _initial_static_atob_array_state(
        self,
        identity: _StaticAtobArrayIdentity,
    ) -> _StaticAtobArrayState:
        elements = identity.allocation.get("elements")
        element_node = (
            elements[0]
            if isinstance(elements, list) and elements and isinstance(elements[0], dict)
            else None
        )
        if element_node is None:
            element = _AtobGlobalPropertyState(
                "custom",
                present=False,
                writable=True,
                configurable=True,
            )
            capture = None
            bound_receivers = _ATOB_UNBOUND_RECEIVER
        else:
            element_scope = self.node_scopes.get(id(element_node), identity.scope)
            value, capture, bound_receivers = self._static_atob_array_value(
                element_node,
                element_scope,
                identity.frame,
            )
            element = _AtobGlobalPropertyState(
                value,
                present=True,
                writable=identity.integrity != "frozen",
                configurable=identity.integrity not in {"frozen", "sealed"},
            )
        return _StaticAtobArrayState(
            element,
            capture,
            extensible=identity.integrity == "mutable",
            length_writable=identity.integrity != "frozen",
            bound_receivers=bound_receivers,
        )

    def _ambiguous_static_atob_array_state(
        self,
        state: _StaticAtobArrayState,
        *,
        bound_receivers: _AtobBoundReceiverAlternatives = _ATOB_UNKNOWN_BOUND_RECEIVERS,
    ) -> _StaticAtobArrayState:
        self.static_atob_projection_ambiguous = True
        return _StaticAtobArrayState(
            _AtobGlobalPropertyState(
                "ambiguous",
                present=None,
                writable=state.element.writable,
                configurable=state.element.configurable,
            ),
            None,
            extensible=state.extensible,
            length_writable=state.length_writable,
            bound_receivers=bound_receivers,
        )

    def _conditional_static_atob_array_state(
        self,
        before: _StaticAtobArrayState,
        after: _StaticAtobArrayState,
        *,
        conditional: bool,
    ) -> _StaticAtobArrayState:
        if not conditional or before == after:
            return after
        bound_receivers = self._join_atob_bound_receivers(
            before.bound_receivers,
            after.bound_receivers,
        )
        if (
            before.element.present is True
            and after.element.present is True
            and before.element.value == "native"
            and after.element.value == "native"
        ):
            return _StaticAtobArrayState(
                _AtobGlobalPropertyState(
                    "native",
                    present=True,
                    writable=(
                        before.element.writable
                        if before.element.writable == after.element.writable
                        else None
                    ),
                    configurable=(
                        before.element.configurable
                        if before.element.configurable == after.element.configurable
                        else None
                    ),
                ),
                before.capture if before.capture is not None else after.capture,
                (before.extensible if before.extensible == after.extensible else None),
                (
                    before.length_writable
                    if before.length_writable == after.length_writable
                    else None
                ),
                bound_receivers,
            )
        return self._ambiguous_static_atob_array_state(
            before,
            bound_receivers=bound_receivers,
        )

    def _static_atob_array_property_key(
        self,
        node: Any,
        scope: _Scope,
    ) -> str | None:
        if not isinstance(node, dict):
            return None
        if node.get("type") == "Literal":
            value = node.get("value")
            if isinstance(value, str):
                return value
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return str(int(value)) if int(value) == value else str(value)
        resolved = self._resolve(
            node,
            scope,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        return resolved.value if resolved is not None else None

    def _static_atob_array_object_properties(
        self,
        node: Any,
        scope: _Scope,
    ) -> dict[str, dict[str, Any]] | None:
        if not isinstance(node, dict) or node.get("type") != "ObjectExpression":
            return None
        result: dict[str, dict[str, Any]] = {}
        for prop in node.get("properties") or []:
            if (
                not isinstance(prop, dict)
                or prop.get("type") != "Property"
                or prop.get("computed")
                or prop.get("kind", "init") != "init"
            ):
                return None
            key = self._static_atob_array_property_key(prop.get("key"), scope)
            value = prop.get("value")
            if key is None or key == "__proto__" or not isinstance(value, dict):
                return None
            result[key] = value
        return result

    def _static_atob_array_target_matches(
        self,
        target: Any,
        identity: _StaticAtobArrayIdentity,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        resolved = self._resolve_static_atob_array_identity(
            target,
            scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        return bool(resolved is not None and resolved.allocation is identity.allocation)

    def _assign_static_atob_array_element(
        self,
        state: _StaticAtobArrayState,
        value_node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        conditional: bool,
    ) -> _StaticAtobArrayState:
        if state.element.present is None or state.element.writable is None:
            return self._ambiguous_static_atob_array_state(state)
        if state.element.present is True and state.element.writable is False:
            return state
        value, capture, bound_receivers = self._static_atob_array_value(
            value_node,
            scope,
            frame,
        )
        after = _StaticAtobArrayState(
            _AtobGlobalPropertyState(
                value,
                present=True,
                writable=(True if state.element.present is False else state.element.writable),
                configurable=(
                    True if state.element.present is False else state.element.configurable
                ),
            ),
            capture if value == "native" else None,
            state.extensible,
            state.length_writable,
            bound_receivers,
        )
        return self._conditional_static_atob_array_state(
            state,
            after,
            conditional=conditional,
        )

    def _apply_static_atob_array_descriptor(
        self,
        state: _StaticAtobArrayState,
        descriptor: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        conditional: bool,
    ) -> _StaticAtobArrayState:
        properties = self._exact_with_properties(descriptor)
        if properties is None:
            return self._ambiguous_static_atob_array_state(state)
        before = state
        if "get" in properties or "set" in properties:
            after = _StaticAtobArrayState(
                _AtobGlobalPropertyState(
                    "custom",
                    present=True,
                    writable=None,
                    configurable=(
                        self._descriptor_boolean(properties, "configurable")
                        if "configurable" in properties
                        else state.element.configurable
                    ),
                ),
                None,
                state.extensible,
                state.length_writable,
                _ATOB_UNKNOWN_BOUND_RECEIVERS,
            )
            return self._conditional_static_atob_array_state(
                before,
                after,
                conditional=conditional,
            )
        value = state.element.value
        capture = state.capture
        bound_receivers = state.bound_receivers
        if "value" in properties:
            value, capture, bound_receivers = self._static_atob_array_value(
                properties["value"],
                scope,
                frame,
            )
        writable = (
            self._descriptor_boolean(properties, "writable")
            if "writable" in properties
            else state.element.writable
        )
        configurable = (
            self._descriptor_boolean(properties, "configurable")
            if "configurable" in properties
            else state.element.configurable
        )
        if writable is None or configurable is None:
            return self._ambiguous_static_atob_array_state(state)
        if state.element.present is True and state.element.configurable is False:
            if configurable or state.element.writable is False and writable:
                return state
            if (
                state.element.writable is False
                and "value" in properties
                and value != state.element.value
            ):
                return state
        after = _StaticAtobArrayState(
            _AtobGlobalPropertyState(
                value,
                present=True,
                writable=writable,
                configurable=configurable,
            ),
            capture if value == "native" else None,
            state.extensible,
            state.length_writable,
            bound_receivers,
        )
        return self._conditional_static_atob_array_state(
            before,
            after,
            conditional=conditional,
        )

    def _apply_static_atob_array_member_effect(
        self,
        state: _StaticAtobArrayState,
        key: str | None,
        operation: Literal["assign", "delete", "update"],
        value_node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        conditional: bool,
    ) -> _StaticAtobArrayState:
        if key is None:
            if (
                state.element.present is True
                and state.element.writable is False
                and state.extensible is False
            ):
                return state
            if operation == "assign":
                value, capture, assigned_bound_receivers = self._static_atob_array_value(
                    value_node,
                    scope,
                    frame,
                )
                possible_state = _StaticAtobArrayState(
                    _AtobGlobalPropertyState(
                        value,
                        present=True,
                        writable=state.element.writable,
                        configurable=state.element.configurable,
                    ),
                    capture if value == "native" else None,
                    state.extensible,
                    state.length_writable,
                    assigned_bound_receivers,
                )
                return self._conditional_static_atob_array_state(
                    state,
                    possible_state,
                    conditional=True,
                )
            return self._ambiguous_static_atob_array_state(state)
        if key == "length":
            if operation == "delete" or state.length_writable is False:
                return state
            if operation != "assign":
                return self._ambiguous_static_atob_array_state(state)
            if (
                isinstance(value_node, dict)
                and value_node.get("type") == "Literal"
                and isinstance(value_node.get("value"), (int, float))
                and not isinstance(value_node.get("value"), bool)
            ):
                length = value_node["value"]
                if int(length) == length and int(length) == 0:
                    after = _StaticAtobArrayState(
                        _AtobGlobalPropertyState(
                            "custom",
                            present=False,
                            writable=True,
                            configurable=True,
                        ),
                        None,
                        state.extensible,
                        state.length_writable,
                    )
                    return self._conditional_static_atob_array_state(
                        state,
                        after,
                        conditional=conditional,
                    )
            return self._ambiguous_static_atob_array_state(state)
        if key != "0":
            return state
        if operation == "assign":
            return self._assign_static_atob_array_element(
                state,
                value_node,
                scope,
                frame,
                conditional=conditional,
            )
        if operation == "delete":
            if state.element.configurable is False:
                return state
            if state.element.configurable is None:
                return self._ambiguous_static_atob_array_state(state)
            after = _StaticAtobArrayState(
                _AtobGlobalPropertyState(
                    "custom",
                    present=False,
                    writable=True,
                    configurable=True,
                ),
                None,
                state.extensible,
                state.length_writable,
            )
            return self._conditional_static_atob_array_state(
                state,
                after,
                conditional=conditional,
            )
        return self._ambiguous_static_atob_array_state(state)

    def _static_atob_array_member_key(
        self,
        member: dict[str, Any],
        scope: _Scope,
    ) -> str | None:
        if not member.get("computed"):
            prop = member.get("property")
            name = prop.get("name") if isinstance(prop, dict) else None
            return name if isinstance(name, str) else None
        return self._static_atob_array_property_key(member.get("property"), scope)

    def _apply_static_atob_array_effect(
        self,
        state: _StaticAtobArrayState,
        node: dict[str, Any],
        identity: _StaticAtobArrayIdentity,
        frame: _AtobInvocationFrame | None,
    ) -> _StaticAtobArrayState:
        scope = self.node_scopes.get(id(node), self.root_scope)
        conditional = self._node_execution_is_conditional(node, scope)
        node_type = node.get("type")
        if node_type in {"AssignmentExpression", "UpdateExpression"}:
            target = (
                node.get("left") if node_type == "AssignmentExpression" else node.get("argument")
            )
            if (
                not isinstance(target, dict)
                or target.get("type") != "MemberExpression"
                or not self._static_atob_array_target_matches(
                    target.get("object"),
                    identity,
                    scope,
                    frame,
                )
            ):
                return state
            return self._apply_static_atob_array_member_effect(
                state,
                self._static_atob_array_member_key(target, scope),
                (
                    "assign"
                    if node_type == "AssignmentExpression" and node.get("operator") == "="
                    else "update"
                ),
                node.get("right"),
                scope,
                frame,
                conditional=conditional,
            )
        if node_type == "UnaryExpression" and node.get("operator") == "delete":
            target = node.get("argument")
            if (
                not isinstance(target, dict)
                or target.get("type") != "MemberExpression"
                or not self._static_atob_array_target_matches(
                    target.get("object"),
                    identity,
                    scope,
                    frame,
                )
            ):
                return state
            return self._apply_static_atob_array_member_effect(
                state,
                self._static_atob_array_member_key(target, scope),
                "delete",
                None,
                scope,
                frame,
                conditional=conditional,
            )
        if node_type != "CallExpression":
            return state
        arguments = node.get("arguments")
        callee = node.get("callee")
        if not isinstance(arguments, list) or not isinstance(callee, dict):
            return state
        method = self._global_object_method(callee, scope)
        if method in {
            ("Object", "freeze"),
            ("Object", "preventExtensions"),
            ("Object", "seal"),
        }:
            if not arguments or not self._static_atob_array_target_matches(
                arguments[0],
                identity,
                scope,
                frame,
            ):
                return state
            element = state.element
            if method == ("Object", "freeze"):
                element = _AtobGlobalPropertyState(
                    element.value,
                    element.present,
                    writable=False,
                    configurable=False,
                )
            elif method == ("Object", "seal"):
                element = _AtobGlobalPropertyState(
                    element.value,
                    element.present,
                    element.writable,
                    configurable=False,
                )
            after = _StaticAtobArrayState(
                element,
                state.capture,
                extensible=False,
                length_writable=(
                    False if method == ("Object", "freeze") else state.length_writable
                ),
                bound_receivers=state.bound_receivers,
            )
            return self._conditional_static_atob_array_state(
                state,
                after,
                conditional=conditional,
            )
        if method == ("Reflect", "set"):
            if len(arguments) < 3 or not self._static_atob_array_target_matches(
                arguments[0],
                identity,
                scope,
                frame,
            ):
                return state
            return self._apply_static_atob_array_member_effect(
                state,
                self._static_atob_array_property_key(arguments[1], scope),
                "assign",
                arguments[2],
                scope,
                frame,
                conditional=conditional,
            )
        if method == ("Object", "defineProperty"):
            if len(arguments) < 3 or not self._static_atob_array_target_matches(
                arguments[0],
                identity,
                scope,
                frame,
            ):
                return state
            key = self._static_atob_array_property_key(arguments[1], scope)
            if key is None:
                return self._ambiguous_static_atob_array_state(state)
            if key != "0":
                return state
            return self._apply_static_atob_array_descriptor(
                state,
                arguments[2],
                scope,
                frame,
                conditional=conditional,
            )
        if method == ("Object", "assign"):
            if not arguments or not self._static_atob_array_target_matches(
                arguments[0],
                identity,
                scope,
                frame,
            ):
                return state
            current = state
            for source in arguments[1:]:
                properties = self._static_atob_array_object_properties(
                    source,
                    scope,
                )
                if properties is None:
                    return self._ambiguous_static_atob_array_state(current)
                for key, value_node in properties.items():
                    current = self._apply_static_atob_array_member_effect(
                        current,
                        key,
                        "assign",
                        value_node,
                        scope,
                        frame,
                        conditional=conditional,
                    )
            return current
        return state

    def _static_atob_array_state_before(
        self,
        identity: _StaticAtobArrayIdentity,
        use_node: dict[str, Any],
        use_scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> _StaticAtobArrayState:
        state = self._initial_static_atob_array_state(identity)
        contexts: list[tuple[_Scope, _EffectPosition, _AtobInvocationFrame | None]] = []
        execution_scope = self._nearest_function_scope(use_scope)
        cutoff = self._effect_position(use_node, at_end=False)
        current_frame = frame
        for _depth in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            contexts.append((execution_scope, cutoff, current_frame))
            matching = self._matching_execution_frame(execution_scope, current_frame)
            if matching is None:
                break
            execution_scope = self._nearest_function_scope(matching.call_scope)
            cutoff = self._effect_position(matching.call_node, at_end=True)
            current_frame = matching.caller_frame
        else:
            self.execution_graph_depth_cap_hit = True
            return self._ambiguous_static_atob_array_state(state)
        allocation_scope = self._nearest_function_scope(identity.scope)
        allocation_position = self._effect_position(identity.allocation, at_end=True)
        for context_scope, context_cutoff, context_frame in reversed(contexts):
            effects = sorted(
                (
                    candidate
                    for candidate in self.nodes
                    if id(candidate) in self.effect_reachable_node_ids
                    and candidate.get("type")
                    in {
                        "AssignmentExpression",
                        "CallExpression",
                        "UnaryExpression",
                        "UpdateExpression",
                    }
                    and self._nearest_function_scope(
                        self.node_scopes.get(id(candidate), self.root_scope)
                    )
                    is context_scope
                    and (
                        context_frame is None or self._frame_executes_node(context_frame, candidate)
                    )
                    and self._effect_position(candidate, at_end=True) < context_cutoff
                    and (
                        context_scope is not allocation_scope
                        or self._effect_position(candidate, at_end=True) > allocation_position
                    )
                ),
                key=lambda candidate: self._effect_position(candidate, at_end=True),
            )
            for effect in effects:
                state = self._apply_static_atob_array_effect(
                    state,
                    effect,
                    identity,
                    context_frame,
                )
        return state

    @staticmethod
    def _initial_static_argument_vector_methods() -> tuple[_StaticArgumentVectorMethod, ...]:
        return tuple(_StaticArgumentVectorMethod(method) for method in _ARRAY_VECTOR_METHODS)

    @staticmethod
    def _static_argument_vector_method(value: str | None) -> _ArrayVectorMethod | None:
        if value == "fill":
            return "fill"
        if value == "push":
            return "push"
        if value == "shift":
            return "shift"
        return None

    def _initial_static_argument_vector_state(
        self,
        identity: _StaticAtobArrayIdentity,
    ) -> _StaticArgumentVectorState:
        expanded = self._expand_static_argument_array(
            identity.allocation,
            identity.scope,
            identity.frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if expanded is None or len(expanded) > _MAX_STATIC_RESOLVE_NODES:
            if expanded is not None:
                self.resolve_node_cap_hit = True
            return _StaticArgumentVectorState(
                None,
                self._initial_static_argument_vector_methods(),
                ambiguous=True,
            )
        writable = identity.integrity != "frozen"
        configurable = identity.integrity not in {"frozen", "sealed"}
        cells = tuple(
            _StaticArgumentVectorCell(
                _ArgumentProjection(
                    element,
                    self.node_scopes.get(id(element), identity.scope),
                    identity.frame,
                ),
                present=True,
                writable=writable,
                configurable=configurable,
            )
            for element in expanded
            if isinstance(element, dict)
        )
        if len(cells) != len(expanded):
            return _StaticArgumentVectorState(
                None,
                self._initial_static_argument_vector_methods(),
                ambiguous=True,
            )
        return _StaticArgumentVectorState(
            cells,
            self._initial_static_argument_vector_methods(),
            extensible=identity.integrity == "mutable",
            length_writable=identity.integrity != "frozen",
        )

    def _ambiguous_static_argument_vector_state(
        self,
        state: _StaticArgumentVectorState,
        *,
        method_authority: bool = False,
    ) -> _StaticArgumentVectorState:
        methods = (
            tuple(
                _StaticArgumentVectorMethod(
                    entry.method,
                    own_state="ambiguous",
                    prototype_state="ambiguous",
                )
                for entry in state.methods
            )
            if method_authority
            else state.methods
        )
        return _StaticArgumentVectorState(
            None,
            methods,
            extensible=state.extensible,
            length_writable=state.length_writable,
            ambiguous=True,
        )

    def _conditional_static_argument_vector_state(
        self,
        before: _StaticArgumentVectorState,
        after: _StaticArgumentVectorState,
        status: _StaticExecutionStatus,
    ) -> _StaticArgumentVectorState:
        if status == "never":
            return before
        if status == "always" or before == after:
            return after
        return self._ambiguous_static_argument_vector_state(
            before,
            method_authority=before.methods != after.methods,
        )

    def _static_argument_vector_execution_status(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> _StaticExecutionStatus:
        current = node
        current_scope = scope
        possible = False
        for _depth in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict):
                return "possible" if possible else "always"
            parent_scope = self.node_scopes.get(id(parent), current_scope)
            parent_type = parent.get("type")
            if parent_type in {"IfStatement", "ConditionalExpression"} and (
                current is parent.get("consequent") or current is parent.get("alternate")
            ):
                truthiness = self._static_truthiness(parent.get("test"), parent_scope)
                if truthiness is None:
                    possible = True
                elif (current is parent.get("consequent")) is not truthiness:
                    return "never"
            elif parent_type == "LogicalExpression" and current is parent.get("right"):
                operator = parent.get("operator")
                truthiness = self._static_truthiness(parent.get("left"), parent_scope)
                nullishness = self._static_nullishness(parent.get("left"), parent_scope)
                if operator == "&&":
                    if truthiness is False:
                        return "never"
                    possible = possible or truthiness is None
                elif operator == "||":
                    if truthiness is True:
                        return "never"
                    possible = possible or truthiness is None
                elif operator == "??":
                    if nullishness is False:
                        return "never"
                    possible = possible or nullishness is None
            elif parent_type in {"ForStatement", "WhileStatement"} and current is parent.get(
                "body"
            ):
                test = parent.get("test")
                truthiness = True if test is None else self._static_truthiness(test, parent_scope)
                if truthiness is False:
                    return "never"
                possible = possible or truthiness is None
            elif parent_type in {
                "CatchClause",
                "DoWhileStatement",
                "ForInStatement",
                "ForOfStatement",
                "SwitchCase",
            }:
                possible = True
            if parent_type in {
                "ArrowFunctionExpression",
                "FunctionDeclaration",
                "FunctionExpression",
                "Program",
            }:
                return "possible" if possible else "always"
            current = parent
            current_scope = parent_scope
        self.execution_graph_depth_cap_hit = True
        return "possible"

    def _is_global_array_constructor(self, node: Any, scope: _Scope) -> bool:
        if not isinstance(node, dict):
            return False
        if node.get("type") == "Identifier":
            return node.get("name") == "Array" and self._lookup_binding("Array", scope) is None
        return bool(
            node.get("type") == "MemberExpression"
            and self._resolved_member_name(node, scope) == "Array"
            and self._is_global_host(node.get("object"), scope)
        )

    def _is_array_prototype(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        resolving: set[int],
    ) -> bool:
        if not isinstance(node, dict):
            return False
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return False
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._is_array_prototype(
                node.get("expression"),
                scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return bool(
                isinstance(expressions, list)
                and expressions
                and self._is_array_prototype(
                    expressions[-1],
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            )
        if node_type == "MemberExpression":
            return bool(
                self._resolved_member_name(node, scope) == "prototype"
                and self._is_global_array_constructor(node.get("object"), scope)
            )
        if node_type == "CallExpression":
            callee = node.get("callee")
            arguments = node.get("arguments")
            return bool(
                isinstance(callee, dict)
                and self._global_object_method(callee, scope, frame=frame)
                == ("Object", "getPrototypeOf")
                and isinstance(arguments, list)
                and len(arguments) == 1
                and self._resolve_static_atob_array_identity(
                    arguments[0],
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=[0],
                    resolving=set(),
                )
                is not None
            )
        if node_type != "Identifier":
            return False
        name = node.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if binding is not None and binding.kind == "parameter":
            projection = self._parameter_projection(binding, frame)
            return bool(
                projection is not None
                and self._is_array_prototype(
                    projection.node,
                    projection.scope,
                    projection.frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            )
        if binding is None or id(binding) in resolving:
            return False
        current = self._exact_binding_value_before(binding, node, scope, frame)
        if current is None:
            return False
        value, value_scope = current
        resolving.add(id(binding))
        try:
            return self._is_array_prototype(
                value,
                value_scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    @staticmethod
    def _static_argument_vector_method_entry(
        state: _StaticArgumentVectorState,
        method: _ArrayVectorMethod,
    ) -> _StaticArgumentVectorMethod:
        return next(entry for entry in state.methods if entry.method == method)

    def _replace_static_argument_vector_method(
        self,
        state: _StaticArgumentVectorState,
        replacement: _StaticArgumentVectorMethod,
    ) -> _StaticArgumentVectorState:
        return _StaticArgumentVectorState(
            state.cells,
            tuple(
                replacement if entry.method == replacement.method else entry
                for entry in state.methods
            ),
            extensible=state.extensible,
            length_writable=state.length_writable,
            ambiguous=state.ambiguous,
        )

    def _static_argument_vector_member_owner(
        self,
        member: dict[str, Any],
        identity: _StaticAtobArrayIdentity,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> Literal["vector", "prototype"] | None:
        if member.get("type") != "MemberExpression":
            return None
        owner = member.get("object")
        if self._static_atob_array_target_matches(owner, identity, scope, frame):
            return "vector"
        if self._is_array_prototype(owner, scope, frame, depth=0, resolving=set()):
            return "prototype"
        return None

    def _static_argument_vector_method_value(
        self,
        value_node: Any,
        method: _ArrayVectorMethod,
        state: _StaticArgumentVectorState,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        resolving: set[int],
    ) -> tuple[_ArrayVectorMethodState, _ArgumentProjection | None]:
        if not isinstance(value_node, dict):
            return "ambiguous", None
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return "ambiguous", None
        if value_node.get("type") in {"ArrowFunctionExpression", "FunctionExpression"}:
            return "custom", _ArgumentProjection(value_node, scope, frame)
        if value_node.get("type") == "MemberExpression" and (
            self._resolved_member_name(value_node, scope) == method
            and self._is_array_prototype(
                value_node.get("object"),
                scope,
                frame,
                depth=depth + 1,
                resolving=set(),
            )
        ):
            entry = self._static_argument_vector_method_entry(state, method)
            return entry.prototype_state, entry.prototype_projection
        if value_node.get("type") == "Identifier":
            name = value_node.get("name")
            binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
            if binding is not None and binding.kind == "function":
                return "custom", _ArgumentProjection(value_node, scope, frame)
            if binding is not None and id(binding) not in resolving:
                current = self._exact_binding_value_before(binding, value_node, scope, frame)
                if current is not None:
                    resolved, resolved_scope = current
                    resolving.add(id(binding))
                    try:
                        return self._static_argument_vector_method_value(
                            resolved,
                            method,
                            state,
                            resolved_scope,
                            frame,
                            depth=depth + 1,
                            resolving=resolving,
                        )
                    finally:
                        resolving.remove(id(binding))
        if value_node.get("type") in {
            "ArrayExpression",
            "ClassExpression",
            "Literal",
            "ObjectExpression",
        }:
            return "custom", _ArgumentProjection(value_node, scope, frame)
        return "ambiguous", None

    def _static_argument_vector_custom_method_is_pure(
        self,
        projection: _ArgumentProjection | None,
    ) -> bool:
        if projection is None:
            return False
        execution_scope = self._resolve_invoked_function(
            projection.node,
            projection.scope,
            depth=0,
            budget=[0],
            resolving=set(),
            frame=projection.frame,
        )
        function_node = (
            self.function_scope_nodes.get(id(execution_scope))
            if execution_scope is not None
            else None
        )
        if not isinstance(function_node, dict):
            return False
        body = function_node.get("body")
        stack = [body] if isinstance(body, dict) else []
        visited = 0
        forbidden = {
            "AssignmentExpression",
            "AwaitExpression",
            "CallExpression",
            "NewExpression",
            "TaggedTemplateExpression",
            "ThrowStatement",
            "UpdateExpression",
            "WithStatement",
            "YieldExpression",
        }
        while stack:
            current = stack.pop()
            visited += 1
            if visited > _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
                return False
            current_type = current.get("type")
            if current_type in forbidden or (
                current_type == "UnaryExpression" and current.get("operator") == "delete"
            ):
                return False
            if current is not function_node and current_type in {
                "ArrowFunctionExpression",
                "FunctionDeclaration",
                "FunctionExpression",
            }:
                continue
            for key, value in current.items():
                if key in {"loc", "range", "raw"}:
                    continue
                if isinstance(value, dict):
                    stack.append(value)
                elif isinstance(value, list):
                    stack.extend(item for item in value if isinstance(item, dict))
        return True

    def _assign_static_argument_vector_cell(
        self,
        state: _StaticArgumentVectorState,
        index: int,
        projection: _ArgumentProjection,
    ) -> _StaticArgumentVectorState:
        if state.cells is None or index < 0 or index >= _MAX_STATIC_RESOLVE_NODES:
            if index >= _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
            return self._ambiguous_static_argument_vector_state(state)
        cells = list(state.cells)
        if index >= len(cells):
            if state.extensible is not True or state.length_writable is not True:
                return (
                    state
                    if state.extensible is False or state.length_writable is False
                    else self._ambiguous_static_argument_vector_state(state)
                )
            cells.extend(
                _StaticArgumentVectorCell(None, present=False)
                for _index in range(index + 1 - len(cells))
            )
        current = cells[index]
        if current.present is True and current.writable is False:
            return state
        if current.present is None or current.writable is None:
            return self._ambiguous_static_argument_vector_state(state)
        if current.present is False and state.extensible is not True:
            return (
                state
                if state.extensible is False
                else self._ambiguous_static_argument_vector_state(state)
            )
        cells[index] = _StaticArgumentVectorCell(
            projection,
            present=True,
            writable=True if current.present is False else current.writable,
            configurable=True if current.present is False else current.configurable,
        )
        return _StaticArgumentVectorState(
            tuple(cells),
            state.methods,
            extensible=state.extensible,
            length_writable=state.length_writable,
            ambiguous=state.ambiguous,
        )

    def _delete_static_argument_vector_cell(
        self,
        state: _StaticArgumentVectorState,
        index: int,
    ) -> _StaticArgumentVectorState:
        if state.cells is None:
            return state
        if index < 0 or index >= len(state.cells):
            return state
        current = state.cells[index]
        if current.present is False or current.configurable is False:
            return state
        if current.present is None or current.configurable is None:
            return self._ambiguous_static_argument_vector_state(state)
        cells = list(state.cells)
        cells[index] = _StaticArgumentVectorCell(None, present=False)
        return _StaticArgumentVectorState(
            tuple(cells),
            state.methods,
            extensible=state.extensible,
            length_writable=state.length_writable,
            ambiguous=state.ambiguous,
        )

    def _resize_static_argument_vector(
        self,
        state: _StaticArgumentVectorState,
        length: int,
    ) -> _StaticArgumentVectorState:
        if (
            state.cells is None
            or length < 0
            or length > _MAX_STATIC_RESOLVE_NODES
            or state.length_writable is not True
        ):
            if length > _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
            return (
                state
                if state.length_writable is False
                else self._ambiguous_static_argument_vector_state(state)
            )
        cells = list(state.cells)
        if length < len(cells):
            if any(
                cell.present is not False and cell.configurable is not True
                for cell in cells[length:]
            ):
                return self._ambiguous_static_argument_vector_state(state)
            del cells[length:]
        else:
            cells.extend(
                _StaticArgumentVectorCell(None, present=False)
                for _index in range(length - len(cells))
            )
        return _StaticArgumentVectorState(
            tuple(cells),
            state.methods,
            extensible=state.extensible,
            length_writable=state.length_writable,
            ambiguous=state.ambiguous,
        )

    @staticmethod
    def _static_argument_vector_index(key: str | None) -> int | None:
        if key is None or not key.isdigit():
            return None
        index = int(key)
        return index if str(index) == key and index < 2**32 - 1 else None

    def _apply_static_argument_vector_member_effect(
        self,
        state: _StaticArgumentVectorState,
        owner: Literal["vector", "prototype"],
        key: str | None,
        operation: Literal["assign", "define", "delete", "update"],
        value_node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        writable: bool = True,
        configurable: bool = True,
    ) -> _StaticArgumentVectorState:
        if key is None:
            return self._ambiguous_static_argument_vector_state(
                state,
                method_authority=True,
            )
        method = self._static_argument_vector_method(key)
        if method is not None:
            entry = self._static_argument_vector_method_entry(state, method)
            if operation == "delete":
                replacement = (
                    _StaticArgumentVectorMethod(
                        method,
                        own_state="absent",
                        prototype_state=entry.prototype_state,
                        prototype_projection=entry.prototype_projection,
                    )
                    if owner == "vector"
                    else _StaticArgumentVectorMethod(
                        method,
                        own_state=entry.own_state,
                        own_projection=entry.own_projection,
                        prototype_state="absent",
                    )
                )
            elif operation == "update":
                replacement = (
                    _StaticArgumentVectorMethod(
                        method,
                        own_state="ambiguous",
                        prototype_state=entry.prototype_state,
                        prototype_projection=entry.prototype_projection,
                    )
                    if owner == "vector"
                    else _StaticArgumentVectorMethod(
                        method,
                        own_state=entry.own_state,
                        own_projection=entry.own_projection,
                        prototype_state="ambiguous",
                    )
                )
            else:
                value_state, projection = self._static_argument_vector_method_value(
                    value_node,
                    method,
                    state,
                    scope,
                    frame,
                    depth=0,
                    resolving=set(),
                )
                replacement = (
                    _StaticArgumentVectorMethod(
                        method,
                        own_state=value_state,
                        own_projection=projection,
                        prototype_state=entry.prototype_state,
                        prototype_projection=entry.prototype_projection,
                    )
                    if owner == "vector"
                    else _StaticArgumentVectorMethod(
                        method,
                        own_state=entry.own_state,
                        own_projection=entry.own_projection,
                        prototype_state=value_state,
                        prototype_projection=projection,
                    )
                )
            return self._replace_static_argument_vector_method(state, replacement)
        index = self._static_argument_vector_index(key)
        if owner == "prototype":
            if index == 0 or key == "length":
                return self._ambiguous_static_argument_vector_state(state)
            return state
        if key == "length":
            if operation != "assign" or not isinstance(value_node, dict):
                return self._ambiguous_static_argument_vector_state(state)
            value = value_node.get("value") if value_node.get("type") == "Literal" else None
            if (
                not isinstance(value, (int, float))
                or isinstance(value, bool)
                or int(value) != value
            ):
                return self._ambiguous_static_argument_vector_state(state)
            return self._resize_static_argument_vector(state, int(value))
        if index is None:
            return state
        if operation == "delete":
            return self._delete_static_argument_vector_cell(state, index)
        if operation == "update" or not isinstance(value_node, dict):
            return self._ambiguous_static_argument_vector_state(state)
        projection = _ArgumentProjection(value_node, scope, frame)
        if operation == "assign":
            return self._assign_static_argument_vector_cell(state, index, projection)
        assigned = self._assign_static_argument_vector_cell(state, index, projection)
        if assigned.cells is None or index >= len(assigned.cells):
            return assigned
        cells = list(assigned.cells)
        cells[index] = _StaticArgumentVectorCell(
            projection,
            present=True,
            writable=writable,
            configurable=configurable,
        )
        return _StaticArgumentVectorState(
            tuple(cells),
            assigned.methods,
            extensible=assigned.extensible,
            length_writable=assigned.length_writable,
            ambiguous=assigned.ambiguous,
        )

    def _apply_static_argument_vector_descriptor(
        self,
        state: _StaticArgumentVectorState,
        owner: Literal["vector", "prototype"],
        key: str | None,
        descriptor: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> _StaticArgumentVectorState:
        properties = self._exact_with_properties(descriptor)
        if properties is None or "get" in properties or "set" in properties:
            return self._ambiguous_static_argument_vector_state(
                state,
                method_authority=True,
            )
        writable = self._literal_boolean(properties.get("writable"), default=False)
        configurable = self._literal_boolean(properties.get("configurable"), default=False)
        if writable is None or configurable is None:
            return self._ambiguous_static_argument_vector_state(
                state,
                method_authority=True,
            )
        return self._apply_static_argument_vector_member_effect(
            state,
            owner,
            key,
            "define",
            properties.get("value"),
            scope,
            frame,
            writable=writable,
            configurable=configurable,
        )

    def _apply_static_argument_vector_direct_effect(
        self,
        state: _StaticArgumentVectorState,
        node: dict[str, Any],
        identity: _StaticAtobArrayIdentity,
        frame: _AtobInvocationFrame | None,
    ) -> _StaticArgumentVectorState:
        scope = self.node_scopes.get(id(node), self.root_scope)
        status = self._static_argument_vector_execution_status(node, scope)
        if status == "never":
            return state
        node_type = node.get("type")
        target = node.get("left") if node_type == "AssignmentExpression" else node.get("argument")
        if not isinstance(target, dict) or target.get("type") != "MemberExpression":
            return state
        owner = self._static_argument_vector_member_owner(target, identity, scope, frame)
        if owner is None:
            return state
        operation: Literal["assign", "define", "delete", "update"]
        if node_type == "AssignmentExpression" and node.get("operator") == "=":
            operation = "assign"
        elif node_type == "UnaryExpression" and node.get("operator") == "delete":
            operation = "delete"
        else:
            operation = "update"
        after = self._apply_static_argument_vector_member_effect(
            state,
            owner,
            self._static_atob_array_member_key(target, scope),
            operation,
            node.get("right"),
            scope,
            frame,
        )
        return self._conditional_static_argument_vector_state(state, after, status)

    def _apply_static_argument_vector_native_method(
        self,
        state: _StaticArgumentVectorState,
        method: _ArrayVectorMethod,
        arguments: list[Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> _StaticArgumentVectorState:
        if state.cells is None or any(
            not isinstance(argument, dict) or argument.get("type") == "SpreadElement"
            for argument in arguments
        ):
            return self._ambiguous_static_argument_vector_state(state)
        if method == "fill":
            if len(arguments) != 1 or any(
                cell.present is None or cell.writable is not True for cell in state.cells
            ):
                return self._ambiguous_static_argument_vector_state(state)
            projection = _ArgumentProjection(arguments[0], scope, frame)
            cells = tuple(
                _StaticArgumentVectorCell(
                    projection,
                    present=True,
                    writable=cell.writable,
                    configurable=cell.configurable,
                )
                for cell in state.cells
            )
            return _StaticArgumentVectorState(
                cells,
                state.methods,
                extensible=state.extensible,
                length_writable=state.length_writable,
                ambiguous=state.ambiguous,
            )
        if method == "push":
            if state.extensible is not True or state.length_writable is not True:
                return self._ambiguous_static_argument_vector_state(state)
            if len(state.cells) + len(arguments) > _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
                return self._ambiguous_static_argument_vector_state(state)
            mutable_cells = [*state.cells]
            mutable_cells.extend(
                _StaticArgumentVectorCell(_ArgumentProjection(argument, scope, frame))
                for argument in arguments
            )
            return _StaticArgumentVectorState(
                tuple(mutable_cells),
                state.methods,
                extensible=state.extensible,
                length_writable=state.length_writable,
                ambiguous=state.ambiguous,
            )
        if arguments or state.length_writable is not True:
            return self._ambiguous_static_argument_vector_state(state)
        if not state.cells:
            return state
        if any(
            cell.present is None or cell.writable is not True or cell.configurable is not True
            for cell in state.cells
        ):
            return self._ambiguous_static_argument_vector_state(state)
        cells = tuple(
            _StaticArgumentVectorCell(
                cell.projection,
                present=cell.present,
                writable=True,
                configurable=True,
            )
            for cell in state.cells[1:]
        )
        return _StaticArgumentVectorState(
            cells,
            state.methods,
            extensible=state.extensible,
            length_writable=state.length_writable,
            ambiguous=state.ambiguous,
        )

    def _static_argument_vector_direct_reference(
        self,
        node: Any,
        identity: _StaticAtobArrayIdentity,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        if not isinstance(node, dict):
            return False
        if node.get("type") == "SpreadElement":
            node = node.get("argument")
        if not isinstance(node, dict):
            return False
        resolved = self._resolve_static_atob_array_identity(
            node,
            scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        return bool(resolved is not None and resolved.allocation is identity.allocation)

    def _static_argument_vector_child_states(
        self,
        state: _StaticArgumentVectorState,
        call: dict[str, Any],
        identity: _StaticAtobArrayIdentity,
        frame: _AtobInvocationFrame | None,
        capture_call: dict[str, Any],
        active_frame_ids: frozenset[int],
        *,
        depth: int,
        budget: list[int],
    ) -> tuple[_StaticArgumentVectorState, ...]:
        children = tuple(
            child
            for child in self.rooted_atob_frames_by_call.get(id(call), ())
            if child.caller_frame is frame
            and child.execution_region == "function"
            and id(child) not in active_frame_ids
        )
        states: list[_StaticArgumentVectorState] = []
        for child in children:
            states.append(
                self._static_argument_vector_effects_before(
                    state,
                    identity,
                    child.execution_scope,
                    (2**63 - 1, 2**63 - 1, 2**63 - 1, 2**63 - 1),
                    child,
                    capture_call,
                    active_frame_ids | {id(child)},
                    depth=depth + 1,
                    budget=budget,
                )
            )
        return tuple(states)

    def _apply_static_argument_vector_call_effect(
        self,
        state: _StaticArgumentVectorState,
        node: dict[str, Any],
        identity: _StaticAtobArrayIdentity,
        frame: _AtobInvocationFrame | None,
        capture_call: dict[str, Any],
        active_frame_ids: frozenset[int],
        *,
        depth: int,
        budget: list[int],
    ) -> _StaticArgumentVectorState:
        if node is capture_call:
            return state
        scope = self.node_scopes.get(id(node), self.root_scope)
        status = self._static_argument_vector_execution_status(node, scope)
        if status == "never":
            return state
        callee = node.get("callee")
        arguments = node.get("arguments")
        if not isinstance(callee, dict) or not isinstance(arguments, list):
            return state
        before = state
        global_method = self._global_object_method(callee, scope, frame=frame)
        owner: Literal["vector", "prototype"] | None
        if global_method in {
            ("Object", "freeze"),
            ("Object", "preventExtensions"),
            ("Object", "seal"),
        }:
            if arguments and self._static_argument_vector_direct_reference(
                arguments[0], identity, scope, frame
            ):
                cells = state.cells
                if cells is not None and global_method in {
                    ("Object", "freeze"),
                    ("Object", "seal"),
                }:
                    cells = tuple(
                        _StaticArgumentVectorCell(
                            cell.projection,
                            present=cell.present,
                            writable=(
                                False if global_method == ("Object", "freeze") else cell.writable
                            ),
                            configurable=False,
                        )
                        for cell in cells
                    )
                after = _StaticArgumentVectorState(
                    cells,
                    state.methods,
                    extensible=False,
                    length_writable=(
                        False if global_method == ("Object", "freeze") else state.length_writable
                    ),
                    ambiguous=state.ambiguous,
                )
                return self._conditional_static_argument_vector_state(before, after, status)
        if global_method == ("Reflect", "set") and len(arguments) >= 3:
            target = arguments[0]
            owner = (
                "vector"
                if self._static_argument_vector_direct_reference(target, identity, scope, frame)
                else "prototype"
                if self._is_array_prototype(
                    target,
                    scope,
                    frame,
                    depth=0,
                    resolving=set(),
                )
                else None
            )
            if owner is not None:
                after = self._apply_static_argument_vector_member_effect(
                    state,
                    owner,
                    self._static_atob_array_property_key(arguments[1], scope),
                    "assign",
                    arguments[2],
                    scope,
                    frame,
                )
                return self._conditional_static_argument_vector_state(before, after, status)
        if global_method == ("Object", "defineProperty") and len(arguments) >= 3:
            target = arguments[0]
            owner = (
                "vector"
                if self._static_argument_vector_direct_reference(target, identity, scope, frame)
                else "prototype"
                if self._is_array_prototype(
                    target,
                    scope,
                    frame,
                    depth=0,
                    resolving=set(),
                )
                else None
            )
            if owner is not None:
                after = self._apply_static_argument_vector_descriptor(
                    state,
                    owner,
                    self._static_atob_array_property_key(arguments[1], scope),
                    arguments[2],
                    scope,
                    frame,
                )
                return self._conditional_static_argument_vector_state(before, after, status)
        if global_method == ("Object", "assign") and arguments:
            target = arguments[0]
            owner = (
                "vector"
                if self._static_argument_vector_direct_reference(target, identity, scope, frame)
                else "prototype"
                if self._is_array_prototype(
                    target,
                    scope,
                    frame,
                    depth=0,
                    resolving=set(),
                )
                else None
            )
            if owner is not None:
                after = state
                for source in arguments[1:]:
                    properties = self._static_atob_array_object_properties(source, scope)
                    if properties is None:
                        after = self._ambiguous_static_argument_vector_state(
                            after,
                            method_authority=True,
                        )
                        break
                    for key, value_node in properties.items():
                        after = self._apply_static_argument_vector_member_effect(
                            after,
                            owner,
                            key,
                            "assign",
                            value_node,
                            scope,
                            frame,
                        )
                return self._conditional_static_argument_vector_state(before, after, status)
        if callee.get(
            "type"
        ) == "MemberExpression" and self._static_argument_vector_direct_reference(
            callee.get("object"), identity, scope, frame
        ):
            resolved_method = self._resolved_member_name(callee, scope)
            method = self._static_argument_vector_method(resolved_method)
            if method is not None:
                entry = self._static_argument_vector_method_entry(state, method)
                method_state = (
                    entry.own_state if entry.own_state != "absent" else entry.prototype_state
                )
                projection = (
                    entry.own_projection
                    if entry.own_state != "absent"
                    else entry.prototype_projection
                )
                if method_state == "native":
                    after = self._apply_static_argument_vector_native_method(
                        state,
                        method,
                        arguments,
                        scope,
                        frame,
                    )
                elif (
                    method_state == "custom"
                    and self._static_argument_vector_custom_method_is_pure(projection)
                ):
                    after = state
                else:
                    after = self._ambiguous_static_argument_vector_state(
                        state,
                        method_authority=method_state == "ambiguous",
                    )
                return self._conditional_static_argument_vector_state(before, after, status)
            return self._conditional_static_argument_vector_state(
                before,
                self._ambiguous_static_argument_vector_state(state),
                status,
            )
        child_states = self._static_argument_vector_child_states(
            state,
            node,
            identity,
            frame,
            capture_call,
            active_frame_ids,
            depth=depth,
            budget=budget,
        )
        if child_states:
            after = child_states[0]
            if any(candidate != after for candidate in child_states[1:]):
                after = self._ambiguous_static_argument_vector_state(
                    state,
                    method_authority=True,
                )
            return self._conditional_static_argument_vector_state(before, after, status)
        if any(
            self._static_argument_vector_direct_reference(argument, identity, scope, frame)
            for argument in arguments
        ):
            return self._conditional_static_argument_vector_state(
                before,
                self._ambiguous_static_argument_vector_state(
                    state,
                    method_authority=True,
                ),
                status,
            )
        return state

    def _static_argument_vector_effects_before(
        self,
        state: _StaticArgumentVectorState,
        identity: _StaticAtobArrayIdentity,
        execution_scope: _Scope,
        cutoff: _EffectPosition,
        frame: _AtobInvocationFrame | None,
        capture_call: dict[str, Any],
        active_frame_ids: frozenset[int],
        *,
        depth: int,
        budget: list[int],
    ) -> _StaticArgumentVectorState:
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return self._ambiguous_static_argument_vector_state(
                state,
                method_authority=True,
            )
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return self._ambiguous_static_argument_vector_state(
                state,
                method_authority=True,
            )
        allocation_scope = self._nearest_function_scope(identity.scope)
        allocation_position = self._effect_position(identity.allocation, at_end=True)
        effects = sorted(
            (
                candidate
                for candidate in self.nodes
                if id(candidate) in self.effect_reachable_node_ids
                and candidate.get("type")
                in {
                    "AssignmentExpression",
                    "CallExpression",
                    "UnaryExpression",
                    "UpdateExpression",
                }
                and self._nearest_function_scope(
                    self.node_scopes.get(id(candidate), self.root_scope)
                )
                is execution_scope
                and (frame is None or self._frame_executes_node(frame, candidate))
                and self._effect_position(candidate, at_end=True) < cutoff
                and (
                    execution_scope is not allocation_scope
                    or self._effect_position(candidate, at_end=True) > allocation_position
                )
            ),
            key=lambda candidate: self._effect_position(candidate, at_end=True),
        )
        current = state
        for effect in effects:
            budget[0] += 1
            if budget[0] > _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
                return self._ambiguous_static_argument_vector_state(
                    current,
                    method_authority=True,
                )
            if effect.get("type") == "CallExpression":
                current = self._apply_static_argument_vector_call_effect(
                    current,
                    effect,
                    identity,
                    frame,
                    capture_call,
                    active_frame_ids,
                    depth=depth + 1,
                    budget=budget,
                )
            else:
                current = self._apply_static_argument_vector_direct_effect(
                    current,
                    effect,
                    identity,
                    frame,
                )
        return current

    def _static_argument_vector_state_before(
        self,
        identity: _StaticAtobArrayIdentity,
        capture_call: dict[str, Any],
        use_node: dict[str, Any],
        use_scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> _StaticArgumentVectorState:
        state = self._initial_static_argument_vector_state(identity)
        contexts: list[tuple[_Scope, _EffectPosition, _AtobInvocationFrame | None]] = []
        execution_scope = self._nearest_function_scope(use_scope)
        cutoff = self._effect_position(use_node, at_end=True)
        current_frame = frame
        for _depth in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            contexts.append((execution_scope, cutoff, current_frame))
            matching = self._matching_execution_frame(execution_scope, current_frame)
            if matching is None:
                break
            execution_scope = self._nearest_function_scope(matching.call_scope)
            cutoff = self._effect_position(matching.call_node, at_end=True)
            current_frame = matching.caller_frame
        else:
            self.execution_graph_depth_cap_hit = True
            return self._ambiguous_static_argument_vector_state(
                state,
                method_authority=True,
            )
        active_frame_ids = frozenset(
            id(context_frame)
            for _context_scope, _context_cutoff, context_frame in contexts
            if context_frame is not None
        )
        budget = [0]
        for context_scope, context_cutoff, context_frame in reversed(contexts):
            state = self._static_argument_vector_effects_before(
                state,
                identity,
                context_scope,
                context_cutoff,
                context_frame,
                capture_call,
                active_frame_ids,
                depth=0,
                budget=budget,
            )
        return state

    def _static_argument_vector_projection_before(
        self,
        vector_node: dict[str, Any],
        vector_scope: _Scope,
        capture_call: dict[str, Any],
        use_node: dict[str, Any],
        use_scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> tuple[Literal["exact", "absent", "ambiguous"], _ArgumentProjection | None]:
        identity = self._resolve_static_atob_array_identity(
            vector_node,
            vector_scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if identity is None:
            return "ambiguous", None
        state = self._static_argument_vector_state_before(
            identity,
            capture_call,
            use_node,
            use_scope,
            frame,
        )
        if state.cells is None or state.ambiguous:
            return "ambiguous", None
        if not state.cells or state.cells[0].present is False:
            return "absent", None
        cell = state.cells[0]
        if cell.present is not True or cell.projection is None:
            return "ambiguous", None
        return "exact", cell.projection

    def _resolve_static_atob_array_member_capture(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> tuple[_Scope, _EffectPosition, _AtobInvocationFrame | None] | None:
        if (
            node.get("type") != "MemberExpression"
            or self._static_atob_array_member_key(node, scope) != "0"
        ):
            return None
        identity = self._resolve_static_atob_array_identity(
            node.get("object"),
            scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if identity is None:
            return None
        state = self._static_atob_array_state_before(
            identity,
            node,
            scope,
            frame,
        )
        return (
            state.capture
            if state.element.present is True and state.element.value == "native"
            else None
        )

    def _array_member_is_bare_snapshot_initializer(
        self,
        node: dict[str, Any],
    ) -> bool:
        current = node
        for _depth in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict):
                return False
            if parent.get("type") in {
                "ChainExpression",
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSTypeAssertion",
            }:
                current = parent
                continue
            return bool(
                parent.get("type") == "VariableDeclarator"
                and parent.get("init") is current
                and isinstance(parent.get("id"), dict)
                and parent["id"].get("type") == "Identifier"
            )
        self.resolve_depth_cap_hit = True
        return False

    def _resolve_atob_intrinsic_capture(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
        frame: _AtobInvocationFrame | None = None,
        allow_array_member_snapshot: bool = False,
    ) -> tuple[_Scope, _EffectPosition, _AtobInvocationFrame | None] | None:
        if not isinstance(node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None

        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._resolve_atob_intrinsic_capture(
                node.get("expression"),
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
                allow_array_member_snapshot=allow_array_member_snapshot,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions", [])
            if not isinstance(expressions, list) or not expressions:
                return None
            return self._resolve_atob_intrinsic_capture(
                expressions[-1],
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
                allow_array_member_snapshot=allow_array_member_snapshot,
            )
        if node_type == "CallExpression":
            callee = node.get("callee")
            if (
                isinstance(callee, dict)
                and callee.get("type") == "MemberExpression"
                and self._resolved_member_name(callee, scope) == "bind"
            ):
                owner = callee.get("object")
                if not self._callable_method_is_native(
                    "bind",
                    owner,
                    callee,
                    scope,
                    frame,
                ):
                    return None
                return self._resolve_atob_intrinsic_capture(
                    owner,
                    scope,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                    frame=frame,
                    allow_array_member_snapshot=allow_array_member_snapshot,
                )
            return None
        if node_type == "MemberExpression":
            if self._resolved_member_name(node, scope) == "atob" and self._is_global_host(
                node.get("object"), scope
            ):
                return scope, self._effect_position(node, at_end=False), frame
            if allow_array_member_snapshot or self._array_member_is_bare_snapshot_initializer(node):
                array_capture = self._resolve_static_atob_array_member_capture(
                    node,
                    scope,
                    frame,
                )
                if array_capture is not None:
                    return array_capture
            return self._resolve_static_atob_object_member_capture(
                node,
                scope,
                frame,
            )
        if node_type != "Identifier":
            return None

        name = node.get("name")
        if not isinstance(name, str):
            return None
        binding = self._lookup_binding(name, scope)
        if binding is not None and binding.kind == "parameter":
            projection = self._parameter_projection(binding, frame)
            if projection is None:
                return None
            return self._resolve_atob_intrinsic_capture(
                projection.node,
                projection.scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=projection.frame,
                allow_array_member_snapshot=allow_array_member_snapshot,
            )
        if name == "atob" and binding is None:
            if self._direct_eval_poisoned_before_frame(
                self._nearest_function_scope(scope),
                self._effect_position(node, at_end=False),
                frame,
            ):
                return None
            return scope, self._effect_position(node, at_end=False), frame
        if binding is None or binding.kind not in {"const", "let", "var"}:
            return None
        state = self._static_atob_binding_state_before(
            binding,
            node,
            scope,
            frame,
            resolving=resolving,
        )
        if state.reachable and state.value == "native":
            return state.capture
        if (
            state.reachable
            and state.value == "ambiguous"
            and state.may_be_native
            and not self.atob_trace_work_limit_hit
        ):
            self.static_atob_origin_ambiguous = True
        return None

    def _resolve(
        self,
        node: Any,
        scope: _Scope,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
        frame: _AtobInvocationFrame | None = None,
        output_limit: int = _MAX_STATIC_VALUE_LENGTH,
        output_limit_reason: Literal["generic", "atob"] = "generic",
    ) -> _ResolvedString | None:
        if not isinstance(node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None
        node_type = node.get("type")
        if node_type == "Literal":
            value = node.get("value")
            if not isinstance(value, str):
                return None
            if len(value) > output_limit:
                if output_limit_reason == "atob":
                    self.atob_decode_limit_hit = True
                else:
                    self.resolve_output_cap_hit = True
                return None
            return _ResolvedString(
                value,
                frozenset({self._literal_key(node, value)}),
                self._decoded_node_source_spans(node, value),
            )

        if node_type == "Identifier":
            name = node.get("name")
            if not isinstance(name, str):
                return None
            binding = self._lookup_binding(name, scope)
            if binding is not None and binding.kind == "parameter":
                projection = self._parameter_projection(binding, frame)
                if projection is None:
                    return None
                return self._resolve(
                    projection.node,
                    projection.scope,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                    frame=projection.frame,
                    output_limit=output_limit,
                    output_limit_reason=output_limit_reason,
                )
            if (
                binding is None
                or binding.kind not in {"const", "let", "var"}
                or not self._binding_is_stable_at(binding, node, scope)
                or id(binding) in resolving
            ):
                return None
            resolving.add(id(binding))
            try:
                return self._resolve(
                    binding.init,
                    binding.scope,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                    frame=frame,
                    output_limit=output_limit,
                    output_limit_reason=output_limit_reason,
                )
            finally:
                resolving.remove(id(binding))

        if node_type == "MemberExpression":
            projection = self._projected_aggregate_member(
                node,
                scope,
                frame,
                depth=depth,
                budget=budget,
            )
            if projection is None:
                return None
            return self._resolve(
                projection.node,
                projection.scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=projection.frame,
                output_limit=output_limit,
                output_limit_reason=output_limit_reason,
            )

        if node_type == "SequenceExpression":
            expressions = node.get("expressions", [])
            if not isinstance(expressions, list) or not expressions:
                return None
            return self._resolve(
                expressions[-1],
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
                output_limit=output_limit,
                output_limit_reason=output_limit_reason,
            )

        if node_type == "BinaryExpression" and node.get("operator") == "+":
            pending: list[Any] = [node]
            leaves: list[dict[str, Any]] = []
            concat_nodes = 0
            while pending:
                current = pending.pop()
                if (
                    isinstance(current, dict)
                    and current.get("type") == "BinaryExpression"
                    and current.get("operator") == "+"
                ):
                    concat_nodes += 1
                    if concat_nodes > _MAX_STATIC_CONCAT_AST_DEPTH:
                        self.resolve_node_cap_hit = True
                        return None
                    pending.append(current.get("right"))
                    pending.append(current.get("left"))
                    continue
                if not isinstance(current, dict):
                    return None
                leaves.append(current)

            value_parts: list[str] = []
            concat_literal_keys: set[_LiteralKey] = set()
            decoded_source_spans: list[DecodedSourceSpan] = []
            provenance_complete = True
            resolved_length = 0
            for leaf in leaves:
                resolved = self._resolve(
                    leaf,
                    scope,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                    frame=frame,
                    output_limit=output_limit,
                    output_limit_reason=output_limit_reason,
                )
                if resolved is None:
                    return None
                value_parts.append(resolved.value)
                concat_literal_keys.update(resolved.literal_keys)
                if resolved.decoded_source_spans is None:
                    provenance_complete = False
                elif provenance_complete:
                    decoded_source_spans.extend(
                        shift_decoded_source_spans(
                            resolved.decoded_source_spans,
                            resolved_length,
                        )
                    )
                resolved_length += len(resolved.value)
                if resolved_length > output_limit:
                    if output_limit_reason == "atob":
                        self.atob_decode_limit_hit = True
                    else:
                        self.resolve_output_cap_hit = True
                    return None
            return _ResolvedString(
                "".join(value_parts),
                frozenset(concat_literal_keys),
                tuple(decoded_source_spans) if provenance_complete else None,
            )

        if node_type == "TemplateLiteral":
            quasis = node.get("quasis", [])
            expressions = node.get("expressions", [])
            if len(quasis) != len(expressions) + 1:
                return None
            parts: list[str] = []
            literal_keys: set[_LiteralKey] = set()
            decoded_span_parts: list[DecodedSourceSpan] = []
            provenance_complete = True
            resolved_length = 0
            for index, quasi in enumerate(quasis):
                if not isinstance(quasi, dict):
                    return None
                value_node = quasi.get("value")
                cooked = value_node.get("cooked") if isinstance(value_node, dict) else None
                if not isinstance(cooked, str):
                    return None
                parts.append(cooked)
                quasi_spans = self._decoded_node_source_spans(
                    quasi,
                    cooked,
                    template=True,
                )
                if quasi_spans is None:
                    provenance_complete = False
                elif provenance_complete:
                    decoded_span_parts.extend(
                        shift_decoded_source_spans(quasi_spans, resolved_length)
                    )
                resolved_length += len(cooked)
                if cooked:
                    literal_keys.add(self._literal_key(quasi, cooked))
                if index < len(expressions):
                    resolved = self._resolve(
                        expressions[index],
                        scope,
                        depth=depth + 1,
                        budget=budget,
                        resolving=resolving,
                        frame=frame,
                        output_limit=output_limit,
                        output_limit_reason=output_limit_reason,
                    )
                    if resolved is None:
                        return None
                    parts.append(resolved.value)
                    if resolved.decoded_source_spans is None:
                        provenance_complete = False
                    elif provenance_complete:
                        decoded_span_parts.extend(
                            shift_decoded_source_spans(
                                resolved.decoded_source_spans,
                                resolved_length,
                            )
                        )
                    resolved_length += len(resolved.value)
                    literal_keys.update(resolved.literal_keys)
                if resolved_length > output_limit:
                    if output_limit_reason == "atob":
                        self.atob_decode_limit_hit = True
                    else:
                        self.resolve_output_cap_hit = True
                    return None
            return _ResolvedString(
                "".join(parts),
                frozenset(literal_keys),
                tuple(decoded_span_parts) if provenance_complete else None,
            )
        return None

    def _collect_candidates(self) -> list[StaticStringCandidate]:
        candidates: list[StaticStringCandidate] = []
        for node in self.nodes:
            node_type = node.get("type")
            parent = self.parents.get(id(node))
            property_name = self._property_name(parent, node)
            contextual_identifier = node_type == "Identifier" and property_name in {
                "storageBucket",
                "storage_bucket",
            }
            composed = node_type in {"BinaryExpression", "TemplateLiteral"} or contextual_identifier
            if node_type == "BinaryExpression" and node.get("operator") != "+":
                continue
            if (
                node_type not in {"Literal", "BinaryExpression", "TemplateLiteral"}
                and not contextual_identifier
            ):
                continue
            value = node.get("value") if node_type == "Literal" else None
            if node_type == "Literal" and not isinstance(value, str):
                continue
            if composed and self._nested_in_string_expression(parent):
                continue
            if node_type == "TemplateLiteral" and isinstance(parent, dict):
                if parent.get("type") == "TaggedTemplateExpression":
                    continue
            scope = self.node_scopes.get(id(node), self.root_scope)
            resolved = self._resolve(
                node,
                scope,
                depth=0,
                budget=[0],
                resolving=set(),
            )
            if resolved is None or len(resolved.value) > _MAX_STATIC_VALUE_LENGTH:
                continue
            start = self._location_start(node)
            source_start, source_end = self._source_node_range(node)
            direct_keys = self._direct_literal_keys(node) if composed else resolved.literal_keys
            if len(candidates) >= _MAX_STATIC_CANDIDATES:
                self.candidate_cap_hit = True
                return []
            candidates.append(
                StaticStringCandidate(
                    value=resolved.value,
                    line=start[0],
                    column=start[1],
                    ast_node_type=str(node_type),
                    source_start=source_start,
                    source_end=source_end,
                    property_name=property_name,
                    composed=composed,
                    literal_keys=resolved.literal_keys,
                    direct_literal_keys=direct_keys,
                    decoded_source_spans=resolved.decoded_source_spans,
                    source_file_hash=(
                        self.file_hash if resolved.decoded_source_spans is not None else None
                    ),
                )
            )
        candidates.sort(
            key=lambda candidate: (
                candidate.source_start,
                0 if candidate.composed else 1,
                -candidate.source_end,
            )
        )
        return candidates

    def _collect_atob_candidates(self) -> list[StaticAtobCandidate]:
        if self.atob_callable_attempt_work_limit_hit:
            return []
        candidates: list[StaticAtobCandidate] = []
        attempted_calls: set[tuple[int, tuple[Any, ...]]] = set()
        seen_candidates: set[
            tuple[
                str,
                str,
                tuple[int, int],
                int,
                int,
            ]
        ] = set()
        for node in self.nodes:
            if (
                id(node) not in self.effect_reachable_node_ids
                or node.get("type") != "CallExpression"
            ):
                continue
            scope = self.node_scopes.get(id(node), self.root_scope)
            execution_scope = self._nearest_function_scope(scope)
            frames: tuple[_AtobInvocationFrame | None, ...]
            if execution_scope is self.root_scope:
                frames = (None,)
            else:
                scope_frames = tuple(
                    frame
                    for frame in self.rooted_atob_frames
                    if frame.execution_scope is execution_scope
                )
                frames = tuple(
                    frame for frame in scope_frames if self._frame_executes_node(frame, node)
                )
                if scope_frames and not frames:
                    if any(
                        self._potential_atob_invocation(
                            node,
                            scope,
                            frame,
                            depth=0,
                            resolving=set(),
                        )
                        for frame in scope_frames
                    ):
                        self._record_blocked_atob_expression(node)
                    continue
            for frame in frames:
                default_owner = self._default_parameter_owner(node, execution_scope)
                if default_owner is not None and (
                    frame is None or id(default_owner) not in frame.active_default_ids
                ):
                    continue
                target_node = self._rooted_callable_attempt_target(node, scope)
                if self._rooted_callable_target_is_unreachable(
                    target_node,
                    scope,
                    frame,
                ):
                    self._record_no_normal_completion_expression(node)
                    continue
                if not (
                    self._potential_atob_invocation(
                        node,
                        scope,
                        frame,
                        depth=0,
                        resolving=set(),
                    )
                    or self._rooted_callable_target_may_resolve(
                        target_node,
                        scope,
                    )
                ):
                    continue
                frame_state_key = (
                    self.atob_frame_semantic_keys.get(id(frame), ()) if frame is not None else ()
                )
                attempt_key = (id(node), frame_state_key)
                if attempt_key in attempted_calls:
                    continue
                attempted_calls.add(attempt_key)
                self.atob_attempt_work += 1
                if self.atob_attempt_work > _MAX_STATIC_ATOB_ATTEMPT_WORK:
                    self.atob_attempt_work_limit_hit = True
                    return []
                call_shape = self._atob_call_shape(node, frame=frame)
                if call_shape is None:
                    continue
                if not self._atob_call_runtime_reachable(
                    node,
                    scope,
                    frame,
                ):
                    self._record_blocked_atob_expression(node)
                    continue
                argument = call_shape.argument
                argument_scope = call_shape.argument_scope
                argument_frame = call_shape.argument_frame
                intrinsic_callee = call_shape.intrinsic_callee
                if not isinstance(argument, dict) or argument.get("type") == "SpreadElement":
                    continue
                expression_start, expression_end = self._node_range(node)
                if expression_end <= expression_start:
                    continue
                if not self._atob_intrinsic_is_active(
                    intrinsic_callee,
                    scope,
                    call_shape.capture_frame,
                ):
                    self.blocked_atob_expression_ranges.add((expression_start, expression_end))
                    continue
                resolved = self._resolve(
                    argument,
                    argument_scope,
                    depth=0,
                    budget=[0],
                    resolving=set(),
                    frame=argument_frame,
                    output_limit=_MAX_STATIC_VALUE_LENGTH + 1,
                    output_limit_reason="atob",
                )
                if resolved is None:
                    continue
                decoded = decode_browser_atob(
                    resolved.value,
                    max_input_chars=_MAX_STATIC_VALUE_LENGTH,
                    max_output_chars=_MAX_STATIC_VALUE_LENGTH,
                )
                if decoded.status in {"input_limit", "output_limit"}:
                    self.atob_decode_limit_hit = True
                    continue
                if not decoded.resolved:
                    continue
                origin_node, _origin_scope, _origin_frame = self._projected_origin(
                    argument,
                    argument_scope,
                    argument_frame,
                )
                line, column = self._location_start(origin_node)
                source_start, source_end = self._source_node_range(origin_node)
                result_range = (
                    frame.result_expression_range
                    if frame is not None
                    and frame.publishes_return_value
                    and (
                        frame.lexical_capture_frame is not None
                        or self._node_is_return_value(node, execution_scope)
                    )
                    else (expression_start, expression_end)
                )
                result_expression_ranges = (
                    (result_range,)
                    if self._atob_result_is_observable(
                        node,
                        scope,
                        frame,
                    )
                    else ()
                )
                candidate_key = (
                    decoded.value,
                    resolved.value,
                    result_range,
                    source_start,
                    source_end,
                )
                if candidate_key in seen_candidates:
                    continue
                seen_candidates.add(candidate_key)
                if len(candidates) >= _MAX_STATIC_ATOB_CANDIDATES:
                    self.atob_candidate_cap_hit = True
                    return []
                candidates.append(
                    StaticAtobCandidate(
                        decoded_value=decoded.value,
                        encoded_value=resolved.value,
                        line=line,
                        column=column,
                        expression_range=(expression_start, expression_end),
                        result_expression_ranges=result_expression_ranges,
                        source_start=source_start,
                        source_end=source_end,
                        composed=origin_node.get("type") != "Literal",
                        literal_keys=resolved.literal_keys,
                        decoded_source_spans=resolved.decoded_source_spans,
                        source_file_hash=(
                            self.file_hash if resolved.decoded_source_spans is not None else None
                        ),
                    )
                )
        candidates.sort(
            key=lambda candidate: (
                candidate.expression_range,
                candidate.line,
                candidate.column,
            )
        )
        self._mark_static_atob_array_projection_ambiguity(candidates)
        return candidates

    def _mark_static_atob_array_projection_ambiguity(
        self,
        candidates: list[StaticAtobCandidate],
    ) -> None:
        candidate_ranges = {candidate.expression_range for candidate in candidates}
        if not candidate_ranges:
            return
        for node in self.nodes:
            if (
                node.get("type") != "MemberExpression"
                or id(node) not in self.effect_reachable_node_ids
                or self._member_is_mutation_target(node)
            ):
                continue
            scope = self.node_scopes.get(id(node), self.root_scope)
            if self._static_atob_array_member_key(node, scope) != "0":
                continue
            execution_scope = self._nearest_function_scope(scope)
            frames: tuple[_AtobInvocationFrame | None, ...] = (
                (None,)
                if execution_scope is self.root_scope
                else tuple(
                    frame
                    for frame in self.rooted_atob_frames
                    if frame.execution_scope is execution_scope
                )
            )
            for frame in frames:
                if frame is not None and not self._frame_executes_node(frame, node):
                    continue
                identity = self._resolve_static_atob_array_identity(
                    node.get("object"),
                    scope,
                    frame,
                    depth=0,
                    budget=[0],
                    resolving=set(),
                )
                if identity is None:
                    continue
                elements = identity.allocation.get("elements")
                element = (
                    elements[0]
                    if isinstance(elements, list) and elements and isinstance(elements[0], dict)
                    else None
                )
                if element is None or self._node_range(element) not in candidate_ranges:
                    continue
                state = self._static_atob_array_state_before(
                    identity,
                    node,
                    scope,
                    frame,
                )
                if state.element.value == "ambiguous" or state.element.present is None:
                    self.static_atob_projection_ambiguous_expression_ranges.add(
                        self._node_range(element)
                    )

    def _default_parameter_owner(
        self,
        node: dict[str, Any],
        execution_scope: _Scope,
    ) -> dict[str, Any] | None:
        current = node
        function_node = self.function_scope_nodes.get(id(execution_scope))
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict) or parent is function_node:
                return None
            if parent.get("type") == "AssignmentPattern" and parent.get("right") is current:
                return parent
            current = parent
        self.execution_graph_depth_cap_hit = True
        return None

    def _projected_origin(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int = 0,
    ) -> tuple[dict[str, Any], _Scope, _AtobInvocationFrame | None]:
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return node, scope, frame
        if node.get("type") == "Identifier":
            name = node.get("name")
            binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
            if binding is not None and binding.kind == "parameter":
                projection = self._parameter_projection(binding, frame)
                if projection is not None:
                    return self._projected_origin(
                        projection.node,
                        projection.scope,
                        projection.frame,
                        depth=depth + 1,
                    )
        if node.get("type") == "MemberExpression":
            projection = self._projected_aggregate_member(
                node,
                scope,
                frame,
                depth=depth,
                budget=[0],
            )
            if projection is not None:
                return self._projected_origin(
                    projection.node,
                    projection.scope,
                    projection.frame,
                    depth=depth + 1,
                )
        return node, scope, frame

    def _static_atob_member_bound_receivers(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> tuple[bool, _AtobBoundReceiverAlternatives]:
        if node.get("type") != "MemberExpression":
            return False, _ATOB_UNBOUND_RECEIVER
        array_key = self._static_atob_array_member_key(node, scope)
        if array_key == "0":
            array_identity = self._resolve_static_atob_array_identity(
                node.get("object"),
                scope,
                frame,
                depth=0,
                budget=[0],
                resolving=set(),
            )
            if array_identity is not None:
                array_state = self._static_atob_array_state_before(
                    array_identity,
                    node,
                    scope,
                    frame,
                )
                return True, array_state.bound_receivers
        member_name = self._resolved_member_name(node, scope)
        object_identity = self._resolve_static_atob_object_identity(
            node.get("object"),
            scope,
            frame,
            depth=0,
            budget=[0],
            resolving=set(),
        )
        if object_identity is None:
            return False, _ATOB_UNBOUND_RECEIVER
        if member_name is None:
            return True, _ATOB_UNKNOWN_BOUND_RECEIVERS
        object_state = self._static_atob_object_state_before(
            object_identity,
            member_name,
            node,
            scope,
            frame,
        )
        return True, object_state.bound_receivers

    def _atob_bound_receiver_alternatives(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int = 0,
        budget: list[int] | None = None,
        resolving: set[int] | None = None,
    ) -> _AtobBoundReceiverAlternatives | None:
        if budget is None:
            budget = [0]
        if resolving is None:
            resolving = set()
        if not isinstance(node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return _ATOB_UNKNOWN_BOUND_RECEIVERS
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return _ATOB_UNKNOWN_BOUND_RECEIVERS
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._atob_bound_receiver_alternatives(
                node.get("expression"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return (
                self._atob_bound_receiver_alternatives(
                    expressions[-1],
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
                if isinstance(expressions, list) and expressions
                else None
            )
        if node_type == "CallExpression":
            callee = node.get("callee")
            arguments = node.get("arguments")
            if (
                not isinstance(callee, dict)
                or callee.get("type") != "MemberExpression"
                or self._resolved_member_name(callee, scope) != "bind"
                or not isinstance(arguments, list)
                or any(
                    isinstance(argument, dict) and argument.get("type") == "SpreadElement"
                    for argument in arguments
                )
            ):
                return None
            owner = callee.get("object")
            existing = self._atob_bound_receiver_alternatives(
                owner,
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
            if existing is None:
                capture = self._resolve_atob_intrinsic_capture(
                    owner,
                    scope,
                    depth=depth + 1,
                    budget=budget,
                    resolving=set(resolving),
                    frame=frame,
                )
                if capture is None:
                    return None
                existing = _ATOB_UNBOUND_RECEIVER
            if "unbound" not in existing:
                return existing
            receiver_state = (
                "valid"
                if not arguments
                else self._atob_receiver_state(
                    arguments[0],
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            )
            rebound = (
                _ATOB_UNKNOWN_BOUND_RECEIVERS
                if receiver_state == "ambiguous"
                else frozenset({receiver_state})
            )
            return (existing - _ATOB_UNBOUND_RECEIVER) | rebound
        if node_type == "MemberExpression":
            if self._is_global_atob_target(node, scope):
                return _ATOB_UNBOUND_RECEIVER
            recognized, bound_receivers = self._static_atob_member_bound_receivers(
                node,
                scope,
                frame,
            )
            return bound_receivers if recognized else None
        if node_type != "Identifier":
            return None
        name = node.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if binding is None and name == "atob":
            return _ATOB_UNBOUND_RECEIVER
        if binding is not None and binding.kind == "parameter":
            projection = self._parameter_projection(binding, frame)
            return (
                self._atob_bound_receiver_alternatives(
                    projection.node,
                    projection.scope,
                    projection.frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
                if projection is not None
                else None
            )
        if binding is None or binding.kind not in {"const", "let", "var"}:
            return None
        state = self._static_atob_binding_state_before(
            binding,
            node,
            scope,
            frame,
            resolving=resolving,
        )
        if state.reachable and state.value == "native":
            return state.bound_receivers
        return None

    def _effective_atob_receiver_state(
        self,
        callable_node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        fallback: _AtobReceiverState,
    ) -> _AtobReceiverState:
        alternatives = self._atob_bound_receiver_alternatives(
            callable_node,
            scope,
            frame,
        )
        if alternatives is None:
            return fallback
        effective = {
            fallback if alternative == "unbound" else alternative for alternative in alternatives
        }
        return next(iter(effective)) if len(effective) == 1 else "ambiguous"

    def _implicit_atob_receiver_state(
        self,
        callee: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> _AtobReceiverState:
        current = callee
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            if not isinstance(current, dict):
                return "valid"
            node_type = current.get("type")
            if node_type in {
                "ChainExpression",
                "ParenthesizedExpression",
                "TSAsExpression",
                "TSNonNullExpression",
                "TSTypeAssertion",
                "TypeCastExpression",
            }:
                current = current.get("expression")
                continue
            if node_type == "SequenceExpression":
                return "valid"
            if node_type == "MemberExpression":
                return self._atob_receiver_state(
                    current.get("object"),
                    scope,
                    frame,
                )
            return "valid"
        self.resolve_depth_cap_hit = True
        return "ambiguous"

    def _record_atob_receiver_authority(
        self,
        node: dict[str, Any],
        frame: _AtobInvocationFrame | None,
        state: _AtobReceiverState,
    ) -> bool:
        if state == "valid":
            return True
        self._record_blocked_atob_expression(node)
        if state == "ambiguous":
            self.static_atob_origin_ambiguous = True
        else:
            self.invalid_atob_receiver_call_keys.add((id(node), self._atob_frame_state_key(frame)))
        return False

    def _runtime_callable_always_throws_receiver(
        self,
        execution_scope: _Scope,
        frame: _AtobInvocationFrame,
        *,
        depth: int,
    ) -> bool:
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return False
        function_node = self.function_scope_nodes.get(id(execution_scope))
        if not isinstance(function_node, dict):
            return False
        call_mode = self._function_scope_call_mode(execution_scope)
        if frame.parameter_definitely_abrupt:
            return call_mode != "async"
        if call_mode != "sync":
            return False
        body = function_node.get("body")
        if (
            function_node.get("type") == "ArrowFunctionExpression"
            and isinstance(body, dict)
            and body.get("type") != "BlockStatement"
        ):
            return self._runtime_expression_always_throws_receiver(
                body,
                execution_scope,
                frame,
                depth=depth + 1,
            )
        return self._runtime_statement_always_throws_receiver(
            body,
            execution_scope,
            frame,
            depth=depth + 1,
        )

    def _runtime_statement_always_throws_receiver(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
    ) -> bool:
        if not isinstance(node, dict) or depth > _MAX_STATIC_RESOLVE_DEPTH:
            return False
        local_scope = self.node_scopes.get(id(node), scope)
        node_type = node.get("type")
        if node_type == "ExpressionStatement":
            return self._runtime_expression_always_throws_receiver(
                node.get("expression"),
                local_scope,
                frame,
                depth=depth + 1,
            )
        if node_type == "VariableDeclaration":
            return any(
                isinstance(declaration, dict)
                and self._runtime_expression_always_throws_receiver(
                    declaration.get("init"),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
                for declaration in node.get("declarations") or []
            )
        if node_type == "ReturnStatement":
            return self._runtime_expression_always_throws_receiver(
                node.get("argument"),
                local_scope,
                frame,
                depth=depth + 1,
            )
        if node_type == "ThrowStatement":
            return True
        if node_type == "BlockStatement":
            for statement in node.get("body") or []:
                if not isinstance(statement, dict):
                    continue
                if self._runtime_statement_always_throws_receiver(
                    statement,
                    local_scope,
                    frame,
                    depth=depth + 1,
                ):
                    return True
                if statement.get("type") in {
                    "BreakStatement",
                    "ContinueStatement",
                    "ReturnStatement",
                }:
                    return False
            return False
        if node_type == "IfStatement":
            if self._runtime_expression_always_throws_receiver(
                node.get("test"),
                local_scope,
                frame,
                depth=depth + 1,
            ):
                return True
            truthiness = self._static_truthiness(node.get("test"), local_scope)
            if truthiness is True:
                return self._runtime_statement_always_throws_receiver(
                    node.get("consequent"),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
            if truthiness is False:
                return self._runtime_statement_always_throws_receiver(
                    node.get("alternate"),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
            return bool(
                node.get("alternate") is not None
                and self._runtime_statement_always_throws_receiver(
                    node.get("consequent"),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
                and self._runtime_statement_always_throws_receiver(
                    node.get("alternate"),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
            )
        if node_type == "TryStatement":
            if self._runtime_statement_always_throws_receiver(
                node.get("finalizer"),
                local_scope,
                frame,
                depth=depth + 1,
            ):
                return True
            if not self._runtime_statement_always_throws_receiver(
                node.get("block"),
                local_scope,
                frame,
                depth=depth + 1,
            ):
                return False
            handler = node.get("handler")
            return bool(
                not isinstance(handler, dict)
                or self._runtime_statement_always_throws_receiver(
                    handler.get("body"),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
            )
        return False

    def _runtime_expression_always_throws_receiver(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
    ) -> bool:
        if not isinstance(node, dict) or depth > _MAX_STATIC_RESOLVE_DEPTH:
            return False
        receiver_key = (id(node), self._atob_frame_state_key(frame))
        if receiver_key in self.invalid_atob_receiver_call_keys:
            return True
        cache_key = (id(node), id(frame))
        cached = self.runtime_receiver_throw_cache.get(cache_key)
        if cached is not None:
            return cached
        local_scope = self.node_scopes.get(id(node), scope)
        node_type = node.get("type")
        result = False
        if node_type == "CallExpression":
            result = any(
                self._runtime_expression_always_throws_receiver(
                    child,
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
                for child in [node.get("callee"), *(node.get("arguments") or [])]
            )
            if not result:
                self._atob_call_shape(node, frame=frame)
                result = receiver_key in self.invalid_atob_receiver_call_keys
            if not result:
                invocation = self._resolve_callable_invocation(
                    node,
                    local_scope,
                    frame,
                )
                if invocation is not None and invocation[0].execution_scope is not None:
                    child_frame = self._matching_call_frame(node, frame)
                    result = bool(
                        child_frame is not None
                        and self._runtime_callable_always_throws_receiver(
                            invocation[0].execution_scope,
                            child_frame,
                            depth=depth + 1,
                        )
                    )
        elif node_type == "NewExpression":
            result = any(
                self._runtime_expression_always_throws_receiver(
                    child,
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
                for child in [node.get("callee"), *(node.get("arguments") or [])]
            )
        elif node_type == "SequenceExpression":
            result = any(
                self._runtime_expression_always_throws_receiver(
                    child,
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
                for child in node.get("expressions") or []
            )
        elif node_type == "LogicalExpression":
            left = node.get("left")
            result = self._runtime_expression_always_throws_receiver(
                left,
                local_scope,
                frame,
                depth=depth + 1,
            )
            if not result:
                operator = node.get("operator")
                truthiness = self._static_truthiness(left, local_scope)
                right_required = (
                    operator == "&&"
                    and truthiness is True
                    or operator == "||"
                    and truthiness is False
                    or operator == "??"
                    and self._static_nullishness(left, local_scope) is True
                )
                result = bool(
                    right_required
                    and self._runtime_expression_always_throws_receiver(
                        node.get("right"),
                        local_scope,
                        frame,
                        depth=depth + 1,
                    )
                )
        elif node_type == "ConditionalExpression":
            test = node.get("test")
            result = self._runtime_expression_always_throws_receiver(
                test,
                local_scope,
                frame,
                depth=depth + 1,
            )
            if not result:
                truthiness = self._static_truthiness(test, local_scope)
                if truthiness is True:
                    result = self._runtime_expression_always_throws_receiver(
                        node.get("consequent"),
                        local_scope,
                        frame,
                        depth=depth + 1,
                    )
                elif truthiness is False:
                    result = self._runtime_expression_always_throws_receiver(
                        node.get("alternate"),
                        local_scope,
                        frame,
                        depth=depth + 1,
                    )
                else:
                    result = bool(
                        self._runtime_expression_always_throws_receiver(
                            node.get("consequent"),
                            local_scope,
                            frame,
                            depth=depth + 1,
                        )
                        and self._runtime_expression_always_throws_receiver(
                            node.get("alternate"),
                            local_scope,
                            frame,
                            depth=depth + 1,
                        )
                    )
        elif node_type == "AssignmentExpression":
            result = any(
                self._runtime_expression_always_throws_receiver(
                    node.get(key),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
                for key in ("left", "right")
            )
            target = node.get("left")
            if (
                not result
                and node.get("operator") == "="
                and isinstance(target, dict)
                and target.get("type") == "Identifier"
            ):
                target_name = target.get("name")
                binding = (
                    self._lookup_binding(target_name, local_scope)
                    if isinstance(target_name, str)
                    else None
                )
                result = bool(
                    binding is not None
                    and binding.kind == "const"
                    and binding.declaration_start < self._range_start(node)
                )
        elif node_type == "BinaryExpression":
            result = any(
                self._runtime_expression_always_throws_receiver(
                    node.get(key),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
                for key in ("left", "right")
            )
        elif node_type == "MemberExpression":
            result = bool(
                self._runtime_expression_always_throws_receiver(
                    node.get("object"),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
                or node.get("computed")
                and self._runtime_expression_always_throws_receiver(
                    node.get("property"),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
            )
        elif node_type in {"ArrayExpression", "ObjectExpression"}:
            child_key = "elements" if node_type == "ArrayExpression" else "properties"
            result = any(
                self._runtime_expression_always_throws_receiver(
                    child,
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
                for child in node.get(child_key) or []
            )
        elif node_type == "Property":
            result = bool(
                node.get("computed")
                and self._runtime_expression_always_throws_receiver(
                    node.get("key"),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
                or self._runtime_expression_always_throws_receiver(
                    node.get("value"),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
            )
        else:
            wrapper_key = {
                "AwaitExpression": "argument",
                "ChainExpression": "expression",
                "ParenthesizedExpression": "expression",
                "SpreadElement": "argument",
                "TaggedTemplateExpression": "tag",
                "TSAsExpression": "expression",
                "TSNonNullExpression": "expression",
                "TSTypeAssertion": "expression",
                "TypeCastExpression": "expression",
                "UnaryExpression": "argument",
                "UpdateExpression": "argument",
                "YieldExpression": "argument",
            }.get(str(node_type))
            result = bool(
                wrapper_key is not None
                and self._runtime_expression_always_throws_receiver(
                    node.get(wrapper_key),
                    local_scope,
                    frame,
                    depth=depth + 1,
                )
            )
        self.runtime_receiver_throw_cache[cache_key] = result
        return result

    @staticmethod
    def _ordered_expression_children(node: dict[str, Any]) -> list[Any]:
        node_type = node.get("type")
        if node_type in {"CallExpression", "NewExpression"}:
            return [node.get("callee"), *(node.get("arguments") or [])]
        if node_type == "SequenceExpression":
            return list(node.get("expressions") or [])
        if node_type == "ArrayExpression":
            return list(node.get("elements") or [])
        return []

    def _atob_call_runtime_reachable(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        current = node
        current_scope = scope
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict):
                break
            parent_scope = self.node_scopes.get(id(parent), current_scope)
            ordered = self._ordered_expression_children(parent)
            if ordered and current in ordered:
                current_index = ordered.index(current)
                if any(
                    self._runtime_expression_always_throws_receiver(
                        child,
                        parent_scope,
                        frame,
                        depth=0,
                    )
                    for child in ordered[:current_index]
                ):
                    return False
            parent_type = parent.get("type")
            if parent_type in {"BlockStatement", "Program"}:
                body = parent.get("body")
                if isinstance(body, list) and current in body:
                    current_index = body.index(current)
                    if any(
                        self._runtime_statement_always_throws_receiver(
                            statement,
                            parent_scope,
                            frame,
                            depth=0,
                        )
                        for statement in body[:current_index]
                    ):
                        return False
            if parent_type in {
                "ArrowFunctionExpression",
                "FunctionDeclaration",
                "FunctionExpression",
            }:
                execution_scope = self._nearest_function_scope(current_scope)
                matching = self._matching_execution_frame(execution_scope, frame)
                return bool(
                    matching is not None
                    and self._atob_call_runtime_reachable(
                        matching.call_node,
                        matching.call_scope,
                        matching.caller_frame,
                    )
                )
            current = parent
            current_scope = parent_scope
        else:
            self.execution_graph_depth_cap_hit = True
            return False
        return True

    def _atob_result_is_observable(
        self,
        node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        current = node
        current_scope = scope
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict):
                return True
            parent_scope = self.node_scopes.get(id(parent), current_scope)
            ordered = self._ordered_expression_children(parent)
            if ordered and current in ordered:
                current_index = ordered.index(current)
                if parent.get("type") == "SequenceExpression" and current_index + 1 < len(ordered):
                    return False
                if any(
                    self._runtime_expression_always_throws_receiver(
                        child,
                        parent_scope,
                        frame,
                        depth=0,
                    )
                    for child in ordered[current_index + 1 :]
                ):
                    return False
            if parent.get("type") in {
                "ArrowFunctionExpression",
                "ExpressionStatement",
                "FunctionDeclaration",
                "FunctionExpression",
                "ReturnStatement",
                "VariableDeclarator",
            }:
                return True
            current = parent
            current_scope = parent_scope
        self.execution_graph_depth_cap_hit = True
        return False

    def _atob_call_shape(
        self,
        node: dict[str, Any],
        *,
        frame: _AtobInvocationFrame | None = None,
    ) -> _AtobCallShape | None:
        arguments = node.get("arguments")
        callee = node.get("callee")
        if not isinstance(arguments, list) or not isinstance(callee, dict):
            return None
        scope = self.node_scopes.get(id(node), self.root_scope)
        callable_node: Any = callee
        explicit_receiver: Any = None
        has_explicit_receiver = False
        uses_implicit_receiver = True
        effective_arguments: list[Any] | None
        resolved_call: tuple[list[Any], dict[str, Any], _AtobInvocationFrame | None] | None
        ambiguity_before = (
            self.static_atob_origin_ambiguous,
            self.static_atob_projection_ambiguous,
        )
        direct_captured_method = (
            self._resolve_captured_method_callable(
                node,
                [],
                scope,
                frame,
                depth=0,
                budget=[0],
                resolving=set(),
                invocation=_ArgumentProjection(node, scope, frame),
            )
            if callee.get("type") == "MemberExpression"
            and self._resolved_member_name(callee, scope) == "call"
            else None
        )
        reflected_capture = self._global_object_method_capture(callee, scope, frame)
        reflected_method = (
            (reflected_capture.owner, reflected_capture.method)
            if reflected_capture is not None
            else None
        )
        if direct_captured_method is not None and direct_captured_method[3] == "apply":
            effective_arguments, intrinsic_callee, capture_frame, _ = direct_captured_method
            uses_implicit_receiver = False
            callable_node = intrinsic_callee
            explicit_receiver = arguments[1]
            has_explicit_receiver = True
            resolved_call = effective_arguments, intrinsic_callee, capture_frame
        elif reflected_method == ("Reflect", "apply"):
            uses_implicit_receiver = False
            if len(arguments) != 3 or not self._reflect_apply_is_native(
                node,
                scope,
                frame,
                capture=reflected_capture,
            ):
                if self._potential_atob_invocation(
                    node,
                    scope,
                    frame,
                    depth=0,
                    resolving=set(),
                ):
                    self._record_blocked_atob_expression(node)
                return None
            callable_node = arguments[0]
            explicit_receiver = arguments[1]
            has_explicit_receiver = True
            argument_array = arguments[2]
            if not isinstance(callable_node, dict) or not isinstance(argument_array, dict):
                return None
            effective_arguments = self._expand_static_argument_array(
                argument_array,
                scope,
                frame,
                depth=0,
                budget=[0],
                resolving=set(),
            )
            resolved_call = (
                self._resolve_atob_effective_call(
                    callable_node,
                    effective_arguments,
                    scope,
                    depth=0,
                    budget=[0],
                    resolving=set(),
                    frame=frame,
                    invocation=_ArgumentProjection(node, scope, frame),
                )
                if effective_arguments is not None
                else None
            )
        elif callee.get("type") == "MemberExpression" and self._resolved_member_name(
            callee, scope
        ) in {"call", "apply"}:
            uses_implicit_receiver = False
            invocation_method = self._resolved_member_name(callee, scope)
            callable_node = callee.get("object")
            explicit_receiver = arguments[0] if arguments else None
            has_explicit_receiver = bool(arguments)
            if not isinstance(callable_node, dict):
                return None
            if invocation_method == "apply":
                if (
                    len(arguments) != 2
                    or not self._callable_method_is_native(
                        "apply",
                        callable_node,
                        node,
                        scope,
                        frame,
                    )
                    or not isinstance(arguments[1], dict)
                ):
                    if self._potential_atob_invocation(
                        node,
                        scope,
                        frame,
                        depth=0,
                        resolving=set(),
                    ):
                        self._record_blocked_atob_expression(node)
                    return None
                effective_arguments = self._expand_static_argument_array(
                    arguments[1],
                    scope,
                    frame,
                    depth=0,
                    budget=[0],
                    resolving=set(),
                )
            else:
                if not self._callable_method_is_native(
                    "call",
                    callable_node,
                    callee,
                    scope,
                    frame,
                ):
                    if self._potential_atob_invocation(
                        node,
                        scope,
                        frame,
                        depth=0,
                        resolving=set(),
                    ):
                        self._record_blocked_atob_expression(node)
                    return None
                effective_arguments = self._expand_static_arguments(
                    arguments[1:],
                    scope,
                    frame,
                )
            resolved_call = (
                self._resolve_atob_effective_call(
                    callable_node,
                    effective_arguments,
                    scope,
                    depth=0,
                    budget=[0],
                    resolving=set(),
                    frame=frame,
                    invocation=_ArgumentProjection(node, scope, frame),
                )
                if effective_arguments is not None
                else None
            )
        else:
            effective_arguments = self._expand_static_arguments(
                arguments,
                scope,
                frame,
            )
            resolved_call = (
                self._resolve_atob_effective_call(
                    callee,
                    effective_arguments,
                    scope,
                    depth=0,
                    budget=[0],
                    resolving=set(),
                    frame=frame,
                    invocation=_ArgumentProjection(node, scope, frame),
                )
                if effective_arguments is not None
                else None
            )
        if resolved_call is None:
            if (
                uses_implicit_receiver
                and self._effective_atob_receiver_state(
                    callable_node,
                    scope,
                    frame,
                    self._implicit_atob_receiver_state(callee, scope, frame),
                )
                == "invalid"
            ):
                (
                    self.static_atob_origin_ambiguous,
                    self.static_atob_projection_ambiguous,
                ) = ambiguity_before
                return None
            callable_invocation = self._resolve_callable_invocation(
                node,
                scope,
                frame,
            )
            if callable_invocation is not None:
                target, projected_arguments = callable_invocation
                if target.execution_scope is not None:
                    return None
                if target.intrinsic_callee is not None and projected_arguments:
                    fallback_receiver = (
                        self._atob_receiver_state(
                            explicit_receiver,
                            scope,
                            frame,
                        )
                        if has_explicit_receiver
                        else self._implicit_atob_receiver_state(
                            callee,
                            scope,
                            frame,
                        )
                    )
                    receiver_state = self._effective_atob_receiver_state(
                        callable_node,
                        scope,
                        frame,
                        fallback_receiver,
                    )
                    if not self._record_atob_receiver_authority(
                        node,
                        frame,
                        receiver_state,
                    ):
                        return None
                    projected_argument = projected_arguments[0]
                    return _AtobCallShape(
                        projected_argument.node,
                        projected_argument.scope,
                        projected_argument.frame,
                        target.intrinsic_callee,
                        target.lexical_capture_frame,
                    )
            if self._potential_atob_invocation(
                node,
                scope,
                frame,
                depth=0,
                resolving=set(),
            ):
                self._record_blocked_atob_expression(node)
            return None
        effective_arguments, intrinsic_callee, capture_frame = resolved_call
        if not effective_arguments:
            return None
        fallback_receiver = (
            self._atob_receiver_state(
                explicit_receiver,
                scope,
                frame,
            )
            if has_explicit_receiver
            else self._implicit_atob_receiver_state(
                callee,
                scope,
                frame,
            )
        )
        receiver_state = self._effective_atob_receiver_state(
            callable_node,
            scope,
            frame,
            fallback_receiver,
        )
        if uses_implicit_receiver and receiver_state == "invalid":
            (
                self.static_atob_origin_ambiguous,
                self.static_atob_projection_ambiguous,
            ) = ambiguity_before
        if not self._record_atob_receiver_authority(
            node,
            frame,
            receiver_state,
        ):
            return None
        argument = effective_arguments[0]
        if isinstance(argument, _ArgumentProjection):
            argument_node = argument.node
            argument_scope = argument.scope
            argument_frame = argument.frame
        else:
            argument_node = argument
            argument_scope = scope
            argument_frame = frame
        return (
            _AtobCallShape(
                argument_node,
                argument_scope,
                argument_frame,
                intrinsic_callee,
                capture_frame,
            )
            if isinstance(argument_node, dict)
            and argument_node.get("type") != "SpreadElement"
            and isinstance(intrinsic_callee, dict)
            else None
        )

    def _record_blocked_atob_expression(self, node: dict[str, Any]) -> None:
        expression_range = self._node_range(node)
        if expression_range[1] > expression_range[0]:
            self.blocked_atob_expression_ranges.add(expression_range)

    def _record_no_normal_completion_expression(
        self,
        node: dict[str, Any],
        *,
        phase: _NoNormalCompletionPhase = "post_arguments",
        barrier_node: Any = None,
        barrier_range: tuple[int, int] | None = None,
        argument_index: int | None = None,
    ) -> None:
        if node.get("type") not in {"CallExpression", "NewExpression"}:
            return
        expression_range = self._node_range(node)
        if expression_range[1] > expression_range[0]:
            self.no_normal_completion_expression_ranges.add(expression_range)
            if barrier_range is None:
                barrier_range = (
                    self._node_range(barrier_node) if isinstance(barrier_node, dict) else None
                )
            if barrier_range is not None and barrier_range[1] <= barrier_range[0]:
                barrier_range = None
            self.no_normal_completion_barriers.add(
                _NoNormalCompletionBarrier(
                    expression_range=expression_range,
                    phase=phase,
                    barrier_range=barrier_range,
                    argument_index=argument_index if phase == "argument" else None,
                )
            )

    def _potential_atob_invocation(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        resolving: set[int],
    ) -> bool:
        if not isinstance(node, dict):
            return False
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return False
        node_type = node.get("type")
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return bool(
                isinstance(expressions, list)
                and expressions
                and self._potential_atob_invocation(
                    expressions[-1],
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            )
        if self._resolve_raw_atob_object(
            node,
            scope,
            frame,
            depth=depth + 1,
            resolving=set(resolving),
        ):
            return True
        if node_type == "MemberExpression":
            if self._static_atob_array_member_key(node, scope) == "0":
                identity = self._resolve_static_atob_array_identity(
                    node.get("object"),
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=[0],
                    resolving=set(resolving),
                )
                if identity is not None:
                    ambiguity_before = (
                        self.static_atob_origin_ambiguous,
                        self.static_atob_projection_ambiguous,
                    )
                    try:
                        state = self._static_atob_array_state_before(
                            identity,
                            node,
                            scope,
                            frame,
                        )
                    finally:
                        (
                            self.static_atob_origin_ambiguous,
                            self.static_atob_projection_ambiguous,
                        ) = ambiguity_before
                    if state.element.present is True and state.element.value == "native":
                        return True
                    if state.element.value == "ambiguous" or state.element.present is None:
                        return True
            member_name = self._resolved_member_name(node, scope)
            return bool(
                member_name in {"call", "bind", "apply", "atob"}
                and self._potential_atob_invocation(
                    node.get("object"),
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            )
        if node_type == "CallExpression":
            callee = node.get("callee")
            arguments = node.get("arguments")
            if self._global_object_method(callee, scope, frame=frame) == ("Reflect", "apply"):
                return bool(
                    isinstance(arguments, list)
                    and arguments
                    and self._potential_atob_invocation(
                        arguments[0],
                        scope,
                        frame,
                        depth=depth + 1,
                        resolving=resolving,
                    )
                )
            return self._potential_atob_invocation(
                callee,
                scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "NewExpression":
            callee = node.get("callee")
            arguments = node.get("arguments")
            if (
                isinstance(callee, dict)
                and callee.get("type") == "Identifier"
                and callee.get("name") == "Proxy"
                and self._lookup_binding("Proxy", scope) is None
            ):
                return bool(
                    isinstance(arguments, list)
                    and arguments
                    and self._potential_atob_invocation(
                        arguments[0],
                        scope,
                        frame,
                        depth=depth + 1,
                        resolving=resolving,
                    )
                )
            return False
        if node_type != "Identifier":
            return False
        name = node.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if binding is None:
            return name == "atob"
        if binding.kind not in {"const", "let", "var"}:
            return False
        binding_state = self._static_atob_binding_state_before(
            binding,
            node,
            scope,
            frame,
            resolving=resolving,
        )
        if not binding_state.reachable:
            return False
        if binding_state.reachable and binding_state.value == "noncallable":
            return True
        if binding_state.may_be_native:
            return True
        if (
            isinstance(binding.init, dict)
            and binding.declaration_start < self._range_start(node)
            and not self._binding_has_prior_write_frame(binding, node, scope, frame)
            and id(binding) not in resolving
        ):
            resolving.add(id(binding))
            try:
                return self._potential_atob_invocation(
                    binding.init,
                    binding.scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            finally:
                resolving.remove(id(binding))
        return False

    def _expand_static_arguments(
        self,
        arguments: list[Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> list[Any] | None:
        expanded: list[Any] = []
        budget = [0]
        for argument in arguments:
            if not isinstance(argument, dict):
                return None
            if argument.get("type") != "SpreadElement":
                expanded.append(argument)
                continue
            spread = self._expand_static_argument_array(
                argument.get("argument"),
                scope,
                frame,
                depth=0,
                budget=budget,
                resolving=set(),
            )
            if spread is None:
                return None
            expanded.extend(spread)
            if len(expanded) > _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
                return None
        return expanded

    def _expand_static_argument_array(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> list[Any] | None:
        if not isinstance(node, dict):
            return None
        container = self._parameter_projection_container(
            node,
            scope,
            frame,
            expected_type="ArrayExpression",
            depth=depth,
            budget=budget,
            resolving=resolving,
        )
        if container is None:
            return None
        array_node, array_scope, array_frame = container
        elements = array_node.get("elements")
        if not isinstance(elements, list):
            return None
        expanded: list[Any] = []
        for element in elements:
            if not isinstance(element, dict):
                return None
            if element.get("type") == "SpreadElement":
                nested = self._expand_static_argument_array(
                    element.get("argument"),
                    array_scope,
                    array_frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
                if nested is None:
                    return None
                expanded.extend(nested)
            else:
                expanded.append(element)
            if len(expanded) > _MAX_STATIC_RESOLVE_NODES:
                self.resolve_node_cap_hit = True
                return None
        return expanded

    def _is_function_prototype(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        return self._exact_callable_intrinsic_object(node, scope, frame) == "Function.prototype"

    def _node_execution_is_conditional(
        self,
        node: dict[str, Any],
        scope: _Scope,
    ) -> bool:
        current = node
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            parent = self.parents.get(id(current))
            if not isinstance(parent, dict):
                return False
            parent_type = parent.get("type")
            parent_scope = self.node_scopes.get(id(parent), scope)
            if parent_type == "IfStatement" and (
                current is parent.get("consequent") or current is parent.get("alternate")
            ):
                if self._static_truthiness(parent.get("test"), parent_scope) is None:
                    return True
            elif parent_type == "ConditionalExpression" and (
                current is parent.get("consequent") or current is parent.get("alternate")
            ):
                if self._static_truthiness(parent.get("test"), parent_scope) is None:
                    return True
            elif (
                parent_type == "LogicalExpression"
                and parent.get("right") is current
                and self._static_truthiness(parent.get("left"), parent_scope) is None
            ):
                return True
            elif parent_type in {
                "DoWhileStatement",
                "ForInStatement",
                "ForOfStatement",
                "ForStatement",
                "SwitchCase",
                "WhileStatement",
            }:
                return True
            if parent_type in {
                "ArrowFunctionExpression",
                "FunctionDeclaration",
                "FunctionExpression",
                "Program",
            }:
                return False
            current = parent
        self.execution_graph_depth_cap_hit = True
        return True

    def _callable_method_is_native(
        self,
        method: _CallableMethod,
        owner: Any,
        use_node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
    ) -> bool:
        ambiguity_before = (
            self.static_atob_origin_ambiguous,
            self.static_atob_projection_ambiguous,
        )
        raw_atob_owner = self._resolve_raw_atob_object(
            owner,
            scope,
            frame,
            depth=0,
            resolving=set(),
        )
        if not raw_atob_owner:
            captured_owner = self._resolve_captured_atob_method(
                owner,
                scope,
                frame,
                depth=0,
                budget=[0],
                resolving=set(),
            )
            intrinsic_capture = self._resolve_atob_intrinsic_capture(
                owner,
                scope,
                depth=0,
                budget=[0],
                resolving=set(),
                frame=frame,
                allow_array_member_snapshot=True,
            )
            if captured_owner is not None or intrinsic_capture is not None:
                state = self._callable_method_state_at(
                    method,
                    use_node,
                    scope,
                    frame,
                    target_mode="prototype",
                    depth=0,
                )
                if state == "ambiguous":
                    self.static_atob_origin_ambiguous = True
                    return False
                return state == "native"
            if self._potential_atob_invocation(
                owner,
                scope,
                frame,
                depth=0,
                resolving=set(),
            ):
                exact_custom_owner = self._exact_custom_callable_value(
                    owner,
                    scope,
                    frame,
                    depth=0,
                    budget=[0],
                    resolving=set(),
                ) or self._exact_custom_callable_value(
                    use_node,
                    scope,
                    frame,
                    depth=0,
                    budget=[0],
                    resolving=set(),
                )
                if exact_custom_owner:
                    (
                        self.static_atob_origin_ambiguous,
                        self.static_atob_projection_ambiguous,
                    ) = ambiguity_before
                else:
                    self.static_atob_origin_ambiguous = True
            return False
        state = self._callable_method_state_at(
            method,
            use_node,
            scope,
            frame,
            target_mode="effective",
            depth=0,
        )
        if state == "ambiguous":
            self.static_atob_origin_ambiguous = True
            return False
        return state == "native"

    def _exact_custom_callable_value(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> bool:
        if not isinstance(node, dict):
            return False
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return False
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return False
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._exact_custom_callable_value(
                node.get("expression"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return bool(
                isinstance(expressions, list)
                and expressions
                and self._exact_custom_callable_value(
                    expressions[-1],
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            )
        if node_type == "ConditionalExpression":
            truthiness = self._static_truthiness(node.get("test"), scope)
            if truthiness is not None:
                return self._exact_custom_callable_value(
                    node.get("consequent" if truthiness else "alternate"),
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            return self._exact_custom_callable_value(
                node.get("consequent"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=set(resolving),
            ) and self._exact_custom_callable_value(
                node.get("alternate"),
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=set(resolving),
            )
        if node_type in {
            "ArrowFunctionExpression",
            "FunctionDeclaration",
            "FunctionExpression",
        }:
            return True
        if node_type == "MemberExpression":
            projection = self._projected_aggregate_member(
                node,
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
            )
            if projection is not None:
                return self._exact_custom_callable_value(
                    projection.node,
                    projection.scope,
                    projection.frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            resolved_method = self._resolved_member_name(node, scope)
            if resolved_method == "call":
                captured_method: _CallableMethod | None = "call"
            elif resolved_method == "bind":
                captured_method = "bind"
            elif resolved_method == "apply":
                captured_method = "apply"
            else:
                captured_method = None
            if captured_method is None:
                return False
            owner = node.get("object")
            if self._resolve_raw_atob_object(
                owner,
                scope,
                frame,
                depth=depth + 1,
                resolving=set(),
            ):
                return (
                    self._callable_method_state_at(
                        captured_method,
                        node,
                        scope,
                        frame,
                        target_mode="effective",
                        depth=depth + 1,
                    )
                    == "custom"
                )
            if self._is_function_prototype(owner, scope, frame):
                return (
                    self._callable_method_state_at(
                        captured_method,
                        node,
                        scope,
                        frame,
                        target_mode="prototype",
                        depth=depth + 1,
                    )
                    == "custom"
                )
            if (
                captured_method == "apply"
                and self._exact_callable_intrinsic_object(owner, scope, frame) == "Reflect"
            ):
                return (
                    self._callable_method_state_at(
                        captured_method,
                        node,
                        scope,
                        frame,
                        target_mode="reflect",
                        depth=depth + 1,
                    )
                    == "custom"
                )
            return False
        if node_type != "Identifier":
            return False
        name = node.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if binding is not None and binding.kind == "parameter":
            projection = self._parameter_projection(binding, frame)
            return bool(
                projection is not None
                and self._exact_custom_callable_value(
                    projection.node,
                    projection.scope,
                    projection.frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=resolving,
                )
            )
        if binding is not None and binding.kind == "function":
            return True
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or id(binding) in resolving
        ):
            return False
        current = self._exact_binding_value_before(binding, node, scope, frame)
        if current is None:
            return False
        value, value_scope = current
        resolving.add(id(binding))
        try:
            return self._exact_custom_callable_value(
                value,
                value_scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    def _reflect_apply_is_native(
        self,
        use_node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        capture: _ResolvedBuiltinMethod | None = None,
    ) -> bool:
        acquisition_node = capture.acquisition_node if capture is not None else use_node
        acquisition_scope = capture.acquisition_scope if capture is not None else scope
        acquisition_frame = capture.acquisition_frame if capture is not None else frame
        state = self._callable_method_state_at(
            "apply",
            acquisition_node,
            acquisition_scope,
            acquisition_frame,
            target_mode="reflect",
            depth=0,
        )
        if state == "ambiguous":
            self.static_atob_origin_ambiguous = True
            return False
        return state == "native"

    def _resolve_raw_atob_object(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        resolving: set[int],
    ) -> bool:
        if not isinstance(node, dict):
            return False
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return False
        node_type = node.get("type")
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            return bool(
                isinstance(expressions, list)
                and expressions
                and self._resolve_raw_atob_object(
                    expressions[-1],
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            )
        if node_type == "MemberExpression":
            return bool(
                self._resolved_member_name(node, scope) == "atob"
                and self._is_global_host(node.get("object"), scope)
            )
        if node_type != "Identifier":
            return False
        name = node.get("name")
        if not isinstance(name, str):
            return False
        binding = self._lookup_binding(name, scope)
        if binding is not None and binding.kind == "parameter":
            projection = self._parameter_projection(binding, frame)
            return bool(
                projection is not None
                and self._resolve_raw_atob_object(
                    projection.node,
                    projection.scope,
                    projection.frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            )
        if name == "atob" and binding is None:
            return True
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or not self._binding_is_stable_at_frame(binding, node, scope, frame)
            or id(binding) in resolving
        ):
            return False
        resolving.add(id(binding))
        try:
            return self._resolve_raw_atob_object(
                binding.init,
                binding.scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    def _callable_method_effects_before(
        self,
        method: _CallableMethod,
        execution_scope: _Scope,
        cutoff: _EffectPosition,
        frame: _AtobInvocationFrame | None,
        *,
        target_scope: _Scope | None,
        active_frame_ids: frozenset[int],
        depth: int,
        budget: list[int],
        resolving: set[tuple[str, int, int, int]],
    ) -> tuple[_CallableMethodEffect, ...] | None:
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.execution_graph_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None
        key = (method, id(execution_scope), id(frame), id(target_scope))
        if key in resolving:
            return None
        resolving.add(key)
        try:
            candidates: list[tuple[_EffectPosition, dict[str, Any], _Scope]] = []
            for candidate in self.nodes:
                if id(candidate) not in self.effect_reachable_node_ids:
                    continue
                candidate_scope = self.node_scopes.get(id(candidate), self.root_scope)
                if self._nearest_function_scope(candidate_scope) is not execution_scope:
                    continue
                if frame is not None and not self._frame_executes_node(frame, candidate):
                    continue
                candidate_position = self._effect_position(candidate, at_end=True)
                if candidate_position >= cutoff:
                    continue
                candidates.append((candidate_position, candidate, candidate_scope))
            candidates.sort(key=lambda item: item[0])

            effects: list[_CallableMethodEffect] = []
            for _position, candidate, candidate_scope in candidates:
                effect = self._callable_method_effect(
                    candidate,
                    method,
                    candidate_scope,
                    frame,
                    target_scope=target_scope,
                    depth=depth + 1,
                )
                if effect is not None:
                    effects.append(effect)

                matching_frames = [
                    child
                    for child in self.rooted_atob_frames_by_call.get(id(candidate), ())
                    if child.caller_frame is frame
                    and id(child) not in active_frame_ids
                    and child.publishes_return_value
                    and child.execution_region == "function"
                ]
                if not matching_frames:
                    continue
                child_traces: list[tuple[_CallableMethodEffect, ...]] = []
                for child in matching_frames:
                    trace = self._callable_method_effects_before(
                        method,
                        child.execution_scope,
                        (2**63 - 1, 2**63 - 1, 2**63 - 1, 2**63 - 1),
                        child,
                        target_scope=target_scope,
                        active_frame_ids=active_frame_ids,
                        depth=depth + 1,
                        budget=budget,
                        resolving=resolving,
                    )
                    if trace is None:
                        return None
                    child_traces.append(trace)
                first_trace = child_traces[0]
                if any(trace != first_trace for trace in child_traces[1:]):
                    return None
                effects.extend(first_trace)
            return tuple(effects)
        finally:
            resolving.remove(key)

    def _callable_method_state_at(
        self,
        method: _CallableMethod,
        use_node: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        target_mode: Literal["callable", "effective", "prototype", "reflect"],
        target_scope: _Scope | None = None,
        depth: int,
    ) -> _CallableMethodState:
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return "ambiguous"
        if target_mode == "callable" and target_scope is None:
            return "ambiguous"
        acquisition_node = use_node
        if use_node.get("type") == "CallExpression":
            callee = use_node.get("callee")
            if isinstance(callee, dict) and callee.get("type") == "MemberExpression":
                acquisition_node = callee
        cache_key = (
            f"{method}:{target_mode}",
            id(acquisition_node),
            id(frame),
            id(target_scope),
        )
        cached = self.callable_method_state_cache.get(cache_key)
        if cached is not None:
            return cached

        own_value: Literal["absent", "native", "custom"] = (
            "native" if target_mode == "reflect" else "absent"
        )
        own_writable = True
        own_configurable = True
        prototype_value: Literal["native", "custom"] = "native"
        prototype_writable = True
        prototype_configurable = True
        prototype_replaced = False

        contexts: list[tuple[_Scope, _EffectPosition, _AtobInvocationFrame | None]] = []
        execution_scope = self._nearest_function_scope(scope)
        position = self._effect_position(acquisition_node, at_end=True)
        current_frame = frame
        for _ in range(_MAX_STATIC_RESOLVE_DEPTH + 1):
            contexts.append((execution_scope, position, current_frame))
            matching = self._matching_execution_frame(execution_scope, current_frame)
            if matching is None:
                break
            execution_scope = self._nearest_function_scope(matching.call_scope)
            position = self._effect_position(matching.call_node, at_end=True)
            current_frame = matching.caller_frame
        else:
            self.execution_graph_depth_cap_hit = True
            return "ambiguous"

        active_frame_ids = frozenset(
            id(context_frame)
            for _context_scope, _cutoff, context_frame in contexts
            if context_frame is not None
        )
        for context_scope, cutoff, context_frame in reversed(contexts):
            effects = self._callable_method_effects_before(
                method,
                context_scope,
                cutoff,
                context_frame,
                target_scope=target_scope if target_mode == "callable" else None,
                active_frame_ids=active_frame_ids,
                depth=depth + 1,
                budget=[0],
                resolving=set(),
            )
            if effects is None:
                self.callable_method_state_cache[cache_key] = "ambiguous"
                return "ambiguous"

            for effect in effects:
                (
                    effect_target,
                    operation,
                    value,
                    writable,
                    configurable,
                    possible,
                ) = effect
                if target_mode == "reflect":
                    if effect_target != "reflect":
                        continue
                elif target_mode == "prototype":
                    if effect_target not in {"prototype", "prototype_link"}:
                        continue
                elif target_mode == "callable":
                    if effect_target == "reflect":
                        continue
                elif effect_target == "reflect":
                    continue
                if possible or value == "ambiguous":
                    self.callable_method_state_cache[cache_key] = "ambiguous"
                    return "ambiguous"
                if effect_target == "prototype_link":
                    prototype_replaced = value != "native"
                    continue
                if effect_target in {"own", "reflect"}:
                    if operation == "delete":
                        if own_value != "absent" and own_configurable:
                            own_value = "absent"
                            own_writable = True
                            own_configurable = True
                    elif operation == "define":
                        if own_value == "absent" or own_configurable:
                            own_value = value
                            own_writable = writable
                            own_configurable = configurable
                    elif own_value == "absent" or own_writable:
                        own_value = value
                        own_writable = True
                        own_configurable = True
                    continue
                if operation == "delete":
                    if prototype_configurable:
                        prototype_value = "custom"
                elif operation == "define":
                    if prototype_configurable:
                        prototype_value = value
                        prototype_writable = writable
                        prototype_configurable = configurable
                elif prototype_writable:
                    prototype_value = value
                    prototype_writable = True
                    prototype_configurable = True

        result: _CallableMethodState
        if target_mode == "reflect":
            result = own_value if own_value != "absent" else "custom"
        elif target_mode == "prototype":
            result = prototype_value
        elif own_value != "absent":
            result = own_value
        elif prototype_replaced:
            result = "custom"
        else:
            result = prototype_value
        self.callable_method_state_cache[cache_key] = result
        return result

    def _callable_method_effect(
        self,
        node: dict[str, Any],
        method: _CallableMethod,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        target_scope: _Scope | None = None,
        depth: int,
    ) -> (
        tuple[
            _CallableMethodTarget,
            Literal["assign", "define", "delete", "replace"],
            Literal["native", "custom", "ambiguous"],
            bool,
            bool,
            bool,
        ]
        | None
    ):
        node_type = node.get("type")
        target_node: Any = None
        operation: Literal["assign", "define", "delete", "replace"] = "assign"
        value_node: Any = None
        writable = True
        configurable = True
        dynamic = False

        if node_type == "AssignmentExpression":
            target_node = node.get("left")
            value_node = node.get("right")
        elif node_type == "UpdateExpression":
            target_node = node.get("argument")
        elif node_type == "UnaryExpression" and node.get("operator") == "delete":
            target_node = node.get("argument")
            operation = "delete"
        elif node_type == "CallExpression":
            call = self._callable_method_call_effect(
                node,
                method,
                scope,
                frame,
                target_scope=target_scope,
            )
            if call is None:
                return None
            (
                target_node,
                operation,
                value_node,
                writable,
                configurable,
                dynamic,
            ) = call
        else:
            return None

        if operation == "replace":
            if self._is_function_prototype(value_node, scope, frame):
                replacement_value: _CallableMethodState = "native"
            elif isinstance(value_node, dict) and (
                value_node.get("type") == "ObjectExpression"
                or (value_node.get("type") == "Literal" and value_node.get("value") is None)
            ):
                replacement_value = "custom"
            else:
                replacement_value = "ambiguous"
            return (
                "prototype_link",
                operation,
                replacement_value,
                True,
                True,
                self._node_execution_is_conditional(node, scope),
            )
        if not isinstance(target_node, dict):
            return None
        target = self._callable_method_effect_target(
            target_node,
            method,
            scope,
            frame,
            target_scope=target_scope,
        )
        if target is None:
            return None
        target_kind, target_dynamic = target
        possible = dynamic or target_dynamic or self._node_execution_is_conditional(node, scope)
        if operation == "delete":
            value: Literal["native", "custom", "ambiguous"] = "custom"
        elif value_node is None:
            value = "custom"
        else:
            value = self._callable_method_value_kind(
                value_node,
                method,
                scope,
                frame,
                depth=depth + 1,
                resolving=set(),
            )
        return (
            target_kind,
            operation,
            value,
            writable,
            configurable,
            possible,
        )

    def _callable_method_effect_target(
        self,
        node: dict[str, Any],
        method: _CallableMethod,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        target_scope: _Scope | None = None,
    ) -> tuple[Literal["own", "prototype", "reflect"], bool] | None:
        if node.get("type") != "MemberExpression":
            return None
        name = self._resolved_member_name(node, scope)
        if name not in {None, method}:
            return None
        owner = node.get("object")
        if self._is_function_prototype(owner, scope, frame):
            return "prototype", name is None
        if (
            method == "apply"
            and self._exact_callable_intrinsic_object(owner, scope, frame) == "Reflect"
        ):
            return "reflect", name is None
        if target_scope is not None:
            resolved_owner = self._resolve_callable_target(
                owner,
                scope,
                frame,
                depth=0,
                budget=[0],
                resolving=set(),
            )
            if (
                resolved_owner is not None
                and resolved_owner.execution_scope is target_scope
                and resolved_owner.intrinsic_callee is None
            ):
                return "own", name is None
            return None
        if self._resolve_raw_atob_object(
            owner,
            scope,
            frame,
            depth=0,
            resolving=set(),
        ):
            return "own", name is None
        return None

    def _callable_method_call_effect(
        self,
        node: dict[str, Any],
        method: _CallableMethod,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        target_scope: _Scope | None = None,
    ) -> tuple[Any, Literal["assign", "define", "replace"], Any, bool, bool, bool] | None:
        global_method = self._global_object_method(node.get("callee"), scope, frame=frame)
        arguments = node.get("arguments")
        if global_method is None or not isinstance(arguments, list):
            return None
        owner_name, operation_name = global_method

        def targets_callable(target: Any) -> bool:
            if target_scope is None:
                return False
            resolved = self._resolve_callable_target(
                target,
                scope,
                frame,
                depth=0,
                budget=[0],
                resolving=set(),
            )
            return bool(
                resolved is not None
                and resolved.execution_scope is target_scope
                and resolved.intrinsic_callee is None
            )

        if (owner_name, operation_name) == ("Object", "setPrototypeOf"):
            if len(arguments) < 2:
                return None
            target = arguments[0]
            if not isinstance(target, dict):
                return None
            if targets_callable(target) or self._resolve_raw_atob_object(
                target,
                scope,
                None,
                depth=0,
                resolving=set(),
            ):
                return target, "replace", arguments[1], True, True, False
            return None
        if len(arguments) < 2 or not isinstance(arguments[0], dict):
            return None
        target_owner = arguments[0]
        if self._is_function_prototype(target_owner, scope, frame):
            pass
        elif (
            method == "apply"
            and self._exact_callable_intrinsic_object(target_owner, scope, frame) == "Reflect"
        ):
            pass
        elif targets_callable(target_owner) or self._resolve_raw_atob_object(
            target_owner,
            scope,
            frame,
            depth=0,
            resolving=set(),
        ):
            pass
        else:
            return None

        if (owner_name, operation_name) == ("Object", "defineProperties"):
            descriptors = self._exact_with_properties(arguments[1])
            synthetic_property = {"type": "Literal", "value": method}
            synthetic_target = {
                "type": "MemberExpression",
                "computed": True,
                "object": target_owner,
                "property": synthetic_property,
            }
            if descriptors is None:
                return synthetic_target, "define", None, False, False, True
            descriptor_node = descriptors.get(method)
            if descriptor_node is None:
                return None
            descriptor = self._exact_with_properties(descriptor_node)
            if descriptor is None or "get" in descriptor or "set" in descriptor:
                return synthetic_target, "define", None, False, False, True
            writable = self._literal_boolean(descriptor.get("writable"), default=False)
            configurable = self._literal_boolean(
                descriptor.get("configurable"),
                default=False,
            )
            if writable is None or configurable is None:
                return synthetic_target, "define", None, False, False, True
            return (
                synthetic_target,
                "define",
                descriptor.get("value"),
                writable,
                configurable,
                False,
            )

        if (owner_name, operation_name) in {
            ("Object", "defineProperty"),
            ("Reflect", "set"),
        }:
            if len(arguments) < 3:
                return None
            property_name = self._literal_string(arguments[1])
            if property_name not in {None, method}:
                return None
            if (owner_name, operation_name) == ("Reflect", "set"):
                return (
                    {
                        "type": "MemberExpression",
                        "computed": True,
                        "object": target_owner,
                        "property": arguments[1],
                    },
                    "assign",
                    arguments[2],
                    True,
                    True,
                    property_name is None,
                )
            descriptor = self._exact_with_properties(arguments[2])
            if descriptor is None or "get" in descriptor or "set" in descriptor:
                return (
                    {
                        "type": "MemberExpression",
                        "computed": True,
                        "object": target_owner,
                        "property": arguments[1],
                    },
                    "define",
                    None,
                    False,
                    False,
                    True,
                )
            writable = self._literal_boolean(descriptor.get("writable"), default=False)
            configurable = self._literal_boolean(
                descriptor.get("configurable"),
                default=False,
            )
            if writable is None or configurable is None:
                return (
                    {
                        "type": "MemberExpression",
                        "computed": True,
                        "object": target_owner,
                        "property": arguments[1],
                    },
                    "define",
                    None,
                    False,
                    False,
                    True,
                )
            return (
                {
                    "type": "MemberExpression",
                    "computed": True,
                    "object": target_owner,
                    "property": arguments[1],
                },
                "define",
                descriptor.get("value"),
                writable,
                configurable,
                property_name is None,
            )
        if (owner_name, operation_name) != ("Object", "assign"):
            return None
        selected_value: Any = None
        dynamic = False
        for source in arguments[1:]:
            properties = self._exact_with_properties(source)
            if properties is None:
                dynamic = True
                continue
            if method in properties:
                selected_value = properties[method]
        if selected_value is None and not dynamic:
            return None
        synthetic_target = {
            "type": "MemberExpression",
            "computed": True,
            "object": target_owner,
            "property": {"type": "Literal", "value": method},
        }
        return synthetic_target, "assign", selected_value, True, True, dynamic

    @staticmethod
    def _literal_boolean(node: Any, *, default: bool) -> bool | None:
        if node is None:
            return default
        if not isinstance(node, dict) or node.get("type") != "Literal":
            return None
        value = node.get("value")
        return value if isinstance(value, bool) else None

    def _callable_method_value_kind(
        self,
        node: Any,
        method: _CallableMethod,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        resolving: set[int],
    ) -> _CallableMethodState:
        if not isinstance(node, dict):
            return "custom"
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return "ambiguous"
        node_type = node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._callable_method_value_kind(
                node.get("expression"),
                method,
                scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            if not isinstance(expressions, list) or not expressions:
                return "ambiguous"
            return self._callable_method_value_kind(
                expressions[-1],
                method,
                scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
        if node_type == "ConditionalExpression":
            truthiness = self._static_truthiness(node.get("test"), scope)
            if truthiness is not None:
                return self._callable_method_value_kind(
                    node.get("consequent" if truthiness else "alternate"),
                    method,
                    scope,
                    frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            consequent = self._callable_method_value_kind(
                node.get("consequent"),
                method,
                scope,
                frame,
                depth=depth + 1,
                resolving=set(resolving),
            )
            alternate = self._callable_method_value_kind(
                node.get("alternate"),
                method,
                scope,
                frame,
                depth=depth + 1,
                resolving=set(resolving),
            )
            return consequent if consequent == alternate else "ambiguous"
        if node_type == "MemberExpression":
            projection = self._projected_aggregate_member(
                node,
                scope,
                frame,
                depth=depth + 1,
                budget=[0],
            )
            if projection is not None:
                return self._callable_method_value_kind(
                    projection.node,
                    method,
                    projection.scope,
                    projection.frame,
                    depth=depth + 1,
                    resolving=resolving,
                )
            name = self._resolved_member_name(node, scope)
            if name != method:
                return "custom"
            owner = node.get("object")
            if self._is_function_prototype(owner, scope, frame):
                return self._callable_method_state_at(
                    method,
                    node,
                    scope,
                    frame,
                    target_mode="prototype",
                    depth=depth + 1,
                )
            if (
                method == "apply"
                and self._exact_callable_intrinsic_object(owner, scope, frame) == "Reflect"
            ):
                return self._callable_method_state_at(
                    method,
                    node,
                    scope,
                    frame,
                    target_mode="reflect",
                    depth=depth + 1,
                )
            if self._resolve_raw_atob_object(
                owner,
                scope,
                frame,
                depth=depth + 1,
                resolving=set(),
            ):
                return self._callable_method_state_at(
                    method,
                    node,
                    scope,
                    frame,
                    target_mode="effective",
                    depth=depth + 1,
                )
            return "custom"
        if node_type != "Identifier":
            return "custom"
        name = node.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if binding is not None and binding.kind == "parameter":
            projection = self._parameter_projection(binding, frame)
            if projection is None:
                return "ambiguous"
            return self._callable_method_value_kind(
                projection.node,
                method,
                projection.scope,
                projection.frame,
                depth=depth + 1,
                resolving=resolving,
            )
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or id(binding) in resolving
        ):
            return "custom"
        current = self._exact_binding_value_before(binding, node, scope, frame)
        if current is None:
            return "ambiguous"
        value, value_scope = current
        resolving.add(id(binding))
        try:
            return self._callable_method_value_kind(
                value,
                method,
                value_scope,
                frame,
                depth=depth + 1,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    def _resolve_captured_atob_method(
        self,
        node: Any,
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> _CapturedAtobMethod | None:
        if not isinstance(node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None
        node_type = node.get("type")
        if node_type == "SequenceExpression":
            expressions = node.get("expressions")
            if not isinstance(expressions, list) or not expressions:
                return None
            return self._resolve_captured_atob_method(
                expressions[-1],
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if node_type == "MemberExpression":
            resolved_method = self._resolved_member_name(node, scope)
            owner = node.get("object")
            if resolved_method == "call":
                method: _CallableMethod = "call"
            elif resolved_method == "bind":
                method = "bind"
            elif resolved_method == "apply":
                method = "apply"
            else:
                return None
            if not isinstance(owner, dict):
                return None
            if not self._callable_method_is_native(
                method,
                owner,
                node,
                scope,
                frame,
            ):
                return None
            return _CapturedAtobMethod(method, owner, frame)
        if node_type != "Identifier":
            return None
        name = node.get("name")
        binding = self._lookup_binding(name, scope) if isinstance(name, str) else None
        if binding is not None and binding.kind == "parameter":
            projection = self._parameter_projection(binding, frame)
            if projection is None:
                return None
            return self._resolve_captured_atob_method(
                projection.node,
                projection.scope,
                projection.frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        if (
            binding is None
            or binding.kind not in {"const", "let", "var"}
            or not isinstance(binding.init, dict)
            or not self._binding_is_stable_at_frame(binding, node, scope, frame)
            or id(binding) in resolving
        ):
            return None
        resolving.add(id(binding))
        try:
            return self._resolve_captured_atob_method(
                binding.init,
                binding.scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
        finally:
            resolving.remove(id(binding))

    def _resolve_captured_method_callable(
        self,
        callable_call: dict[str, Any],
        supplied_arguments: list[Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
        invocation: _ArgumentProjection | None = None,
    ) -> tuple[list[Any], dict[str, Any], _AtobInvocationFrame | None, _CallableMethod] | None:
        callee = callable_call.get("callee")
        arguments = callable_call.get("arguments")
        if (
            not isinstance(callee, dict)
            or callee.get("type") != "MemberExpression"
            or not isinstance(arguments, list)
            or not arguments
            or any(
                isinstance(argument, dict) and argument.get("type") == "SpreadElement"
                for argument in arguments
            )
        ):
            return None
        resolved_invocation_method = self._resolved_member_name(callee, scope)
        if resolved_invocation_method == "call":
            invocation_method: _CallableMethod = "call"
        elif resolved_invocation_method == "bind":
            invocation_method = "bind"
        else:
            return None
        captured = self._resolve_captured_atob_method(
            callee.get("object"),
            scope,
            frame,
            depth=depth + 1,
            budget=budget,
            resolving=resolving,
        )
        if captured is None:
            return None
        if (
            self._callable_method_state_at(
                invocation_method,
                callee,
                scope,
                frame,
                target_mode="prototype",
                depth=depth + 1,
            )
            != "native"
        ):
            return None
        receiver = arguments[0]
        if not self._resolve_raw_atob_object(
            receiver,
            scope,
            frame,
            depth=depth + 1,
            resolving=set(),
        ):
            return None
        method_arguments = [*arguments[1:], *supplied_arguments]
        if captured.method == "apply":
            if len(method_arguments) < 2 or not isinstance(method_arguments[1], dict):
                return None
            receiver_state = self._atob_receiver_state(
                method_arguments[0],
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=set(),
            )
            if receiver_state == "ambiguous":
                self.static_atob_origin_ambiguous = True
                return None
            if receiver_state != "valid":
                return None
            effective_arguments: list[Any] | None
            if invocation_method == "bind" and invocation is not None:
                vector_status, vector_projection = self._static_argument_vector_projection_before(
                    method_arguments[1],
                    scope,
                    callable_call,
                    invocation.node,
                    invocation.scope,
                    invocation.frame,
                )
                if vector_status == "ambiguous":
                    self.static_atob_projection_ambiguous = True
                    self._record_blocked_atob_expression(invocation.node)
                    return None
                effective_arguments = (
                    [vector_projection]
                    if vector_status == "exact" and vector_projection is not None
                    else []
                )
                if vector_status == "absent":
                    self._record_blocked_atob_expression(invocation.node)
            else:
                effective_arguments = self._expand_static_argument_array(
                    method_arguments[1],
                    scope,
                    frame,
                    depth=depth + 1,
                    budget=budget,
                    resolving=set(),
                )
            if effective_arguments is None:
                return None
            return (
                effective_arguments,
                captured.intrinsic_callee,
                captured.capture_frame,
                captured.method,
            )
        if invocation_method == "bind" and captured.method == "call":
            if not method_arguments:
                return None
            return (
                method_arguments[1:],
                captured.intrinsic_callee,
                captured.capture_frame,
                captured.method,
            )
        if invocation_method == "call" and captured.method == "bind":
            if not method_arguments:
                return None
            return (
                method_arguments[1:],
                captured.intrinsic_callee,
                captured.capture_frame,
                captured.method,
            )
        return None

    def _resolve_atob_effective_call(
        self,
        callable_node: Any,
        supplied_arguments: list[Any],
        scope: _Scope,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
        frame: _AtobInvocationFrame | None = None,
        invocation: _ArgumentProjection | None = None,
    ) -> tuple[list[Any], dict[str, Any], _AtobInvocationFrame | None] | None:
        if not isinstance(callable_node, dict):
            return None
        budget[0] += 1
        if depth > _MAX_STATIC_RESOLVE_DEPTH:
            self.resolve_depth_cap_hit = True
            return None
        if budget[0] > _MAX_STATIC_RESOLVE_NODES:
            self.resolve_node_cap_hit = True
            return None
        node_type = callable_node.get("type")
        if node_type in {
            "ChainExpression",
            "ParenthesizedExpression",
            "TSAsExpression",
            "TSNonNullExpression",
            "TSTypeAssertion",
            "TypeCastExpression",
        }:
            return self._resolve_atob_effective_call(
                callable_node.get("expression"),
                supplied_arguments,
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
                invocation=invocation,
            )
        if node_type == "SequenceExpression":
            expressions = callable_node.get("expressions", [])
            if not isinstance(expressions, list) or not expressions:
                return None
            return self._resolve_atob_effective_call(
                expressions[-1],
                supplied_arguments,
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
                invocation=invocation,
            )
        if node_type == "Identifier":
            name = callable_node.get("name")
            if not isinstance(name, str):
                return None
            binding = self._lookup_binding(name, scope)
            if binding is not None:
                if binding.kind == "parameter":
                    projection = self._parameter_projection(binding, frame)
                    if projection is None:
                        return None
                    return self._resolve_atob_effective_call(
                        projection.node,
                        supplied_arguments,
                        projection.scope,
                        depth=depth + 1,
                        budget=budget,
                        resolving=resolving,
                        frame=projection.frame,
                        invocation=invocation,
                    )
                if binding.kind not in {"const", "let", "var"}:
                    return None
                state = self._static_atob_binding_state_before(
                    binding,
                    callable_node,
                    scope,
                    frame,
                    resolving=resolving,
                )
                stable_initializer = bool(
                    isinstance(binding.init, dict)
                    and binding.declaration_start < self._range_start(callable_node)
                    and not self._binding_has_prior_write_frame(
                        binding,
                        callable_node,
                        scope,
                        frame,
                    )
                    and id(binding) not in resolving
                )
                if stable_initializer and not (state.value == "ambiguous" and state.may_be_native):
                    resolving.add(id(binding))
                    try:
                        resolved_initializer = self._resolve_atob_effective_call(
                            binding.init,
                            supplied_arguments,
                            binding.scope,
                            depth=depth + 1,
                            budget=budget,
                            resolving=resolving,
                            frame=frame,
                            invocation=invocation,
                        )
                    finally:
                        resolving.remove(id(binding))
                    if resolved_initializer is not None:
                        return resolved_initializer
                if state.reachable and state.value == "native":
                    return supplied_arguments, callable_node, frame
                if (
                    state.reachable
                    and state.value == "ambiguous"
                    and state.may_be_native
                    and not self.atob_trace_work_limit_hit
                ):
                    self.static_atob_origin_ambiguous = True
                return None
        if node_type == "CallExpression":
            captured_method = self._resolve_captured_method_callable(
                callable_node,
                supplied_arguments,
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                invocation=invocation,
            )
            if captured_method is not None:
                return captured_method[:3]
            returned = self._exact_returned_atob_capture(
                callable_node,
                scope,
                frame,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
            )
            if returned is not None:
                returned_callee, returned_frame = returned
                return supplied_arguments, returned_callee, returned_frame
            bind_callee = callable_node.get("callee")
            bind_arguments = callable_node.get("arguments")
            if (
                not isinstance(bind_callee, dict)
                or bind_callee.get("type") != "MemberExpression"
                or self._resolved_member_name(bind_callee, scope) != "bind"
                or not isinstance(bind_arguments, list)
                or any(
                    isinstance(argument, dict) and argument.get("type") == "SpreadElement"
                    for argument in bind_arguments
                )
            ):
                return None
            bind_owner = bind_callee.get("object")
            if not self._callable_method_is_native(
                "bind",
                bind_owner,
                bind_callee,
                scope,
                frame,
            ):
                return None
            return self._resolve_atob_effective_call(
                bind_owner,
                [*bind_arguments[1:], *supplied_arguments],
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
                invocation=invocation,
            )
        if (
            self._resolve_atob_intrinsic_capture(
                callable_node,
                scope,
                depth=depth + 1,
                budget=budget,
                resolving=resolving,
                frame=frame,
                allow_array_member_snapshot=True,
            )
            is None
        ):
            return None
        return supplied_arguments, callable_node, frame

    def _exact_returned_atob_capture(
        self,
        callable_call: dict[str, Any],
        scope: _Scope,
        frame: _AtobInvocationFrame | None,
        *,
        depth: int,
        budget: list[int],
        resolving: set[int],
    ) -> tuple[dict[str, Any], _AtobInvocationFrame] | None:
        if callable_call.get("optional"):
            return None
        arguments = callable_call.get("arguments")
        if arguments != []:
            return None
        matching_frames = self.rooted_atob_frames_by_call.get(id(callable_call), ())
        returned_frame = next(
            (candidate for candidate in matching_frames if candidate.caller_frame is frame),
            None,
        )
        if returned_frame is None or not returned_frame.publishes_return_value:
            return None
        function_node = self.function_scope_nodes.get(id(returned_frame.execution_scope))
        if not isinstance(function_node, dict) or function_node.get("params") != []:
            return None
        body = function_node.get("body")
        return_expression: Any = None
        if (
            function_node.get("type") == "ArrowFunctionExpression"
            and isinstance(body, dict)
            and body.get("type") != "BlockStatement"
        ):
            return_expression = body
        elif isinstance(body, dict) and body.get("type") == "BlockStatement":
            statements = body.get("body")
            if (
                isinstance(statements, list)
                and len(statements) == 1
                and isinstance(statements[0], dict)
                and statements[0].get("type") == "ReturnStatement"
            ):
                return_expression = statements[0].get("argument")
        if not isinstance(return_expression, dict):
            return None
        capture = self._resolve_atob_intrinsic_capture(
            return_expression,
            returned_frame.execution_scope,
            depth=depth + 1,
            budget=budget,
            resolving=resolving,
            frame=returned_frame,
        )
        if capture is None:
            return None
        return return_expression, returned_frame

    def _direct_literal_keys(self, root: dict[str, Any]) -> frozenset[_LiteralKey]:
        keys: set[_LiteralKey] = set()
        stack: list[Any] = [root]
        visited = 0
        while stack and visited < _MAX_STATIC_CONCAT_PROVENANCE_NODES:
            current = stack.pop()
            if not isinstance(current, dict):
                continue
            visited += 1
            node_type = current.get("type")
            if node_type == "Literal" and isinstance(current.get("value"), str):
                keys.add(self._literal_key(current, current["value"]))
            elif node_type == "TemplateElement":
                value_node = current.get("value")
                cooked = value_node.get("cooked") if isinstance(value_node, dict) else None
                if isinstance(cooked, str) and cooked:
                    keys.add(self._literal_key(current, cooked))
            for key, value in current.items():
                if key in {"loc", "range", "raw"}:
                    continue
                if isinstance(value, dict):
                    stack.append(value)
                elif isinstance(value, list):
                    stack.extend(item for item in value if isinstance(item, dict))
        if stack:
            self.concat_provenance_cap_hit = True
            return frozenset()
        return frozenset(keys)

    def _nested_in_string_expression(self, parent: dict[str, Any] | None) -> bool:
        return bool(
            isinstance(parent, dict)
            and (
                (parent.get("type") == "BinaryExpression" and parent.get("operator") == "+")
                or parent.get("type") == "TemplateLiteral"
            )
        )

    def _property_name(
        self,
        parent: dict[str, Any] | None,
        node: dict[str, Any],
    ) -> str | None:
        if not isinstance(parent, dict):
            return None
        if parent.get("type") == "Property" and parent.get("value") is node:
            return _static_property_name(parent)
        if parent.get("type") == "VariableDeclarator" and parent.get("init") is node:
            identifier = parent.get("id")
            if isinstance(identifier, dict) and identifier.get("type") == "Identifier":
                name = identifier.get("name")
                return name if isinstance(name, str) else None
        if parent.get("type") == "AssignmentExpression" and parent.get("right") is node:
            target = parent.get("left")
            if isinstance(target, dict) and target.get("type") == "Identifier":
                name = target.get("name")
                return name if isinstance(name, str) else None
            if isinstance(target, dict) and target.get("type") == "MemberExpression":
                property_node = target.get("property")
                if isinstance(property_node, dict):
                    if property_node.get("type") == "Identifier" and not target.get("computed"):
                        name = property_node.get("name")
                        return name if isinstance(name, str) else None
                    if property_node.get("type") == "Literal":
                        value = property_node.get("value")
                        return value if isinstance(value, str) else None
        return None

    def _literal_key(self, node: dict[str, Any], value: str) -> _LiteralKey:
        line, column = self._location_start(node)
        return line, column, value

    def _decoded_node_source_spans(
        self,
        node: dict[str, Any],
        value: str,
        *,
        template: bool = False,
    ) -> tuple[DecodedSourceSpan, ...] | None:
        if not self.source_identity_matches:
            return None
        source_start, source_end = self._source_node_range(node)
        if source_start < 0 or source_end <= source_start:
            return None
        if template:
            value_node = node.get("value")
            raw = value_node.get("raw") if isinstance(value_node, dict) else None
            if not isinstance(raw, str):
                return None
            body_start = source_start + 1
            body_end = body_start + len(raw)
            if body_end > source_end or self.source_content[body_start:body_end] != raw:
                return None
            decoded = decode_js_template_element(raw, source_start=body_start)
        else:
            raw = node.get("raw")
            if not isinstance(raw, str) or self.source_content[source_start:source_end] != raw:
                return None
            decoded = decode_js_string_literal(raw, source_start=source_start)
        if (
            not decoded.complete
            or not decoded.valid
            or not decoded.provenance_complete
            or decoded.value != value
        ):
            return None
        return decoded.source_spans

    def _location_start(self, node: dict[str, Any]) -> tuple[int, int]:
        start = (node.get("loc") or {}).get("start", {})
        line = start.get("line")
        column = start.get("column")
        return (
            line if isinstance(line, int) else 0,
            column if isinstance(column, int) else 0,
        )

    def _node_range(self, node: dict[str, Any]) -> tuple[int, int]:
        value = node.get("range")
        if (
            isinstance(value, list)
            and len(value) == 2
            and isinstance(value[0], int)
            and isinstance(value[1], int)
        ):
            return value[0], value[1]
        return 0, 0

    def _source_node_range(self, node: dict[str, Any]) -> tuple[int, int]:
        raw_start, raw_end = self._node_range(node)
        if not self.source_offsets_are_utf16:
            return raw_start, raw_end
        location = node.get("loc") or {}
        start = location.get("start") or {}
        end = location.get("end") or {}
        return (
            self._source_offset(start, raw_start),
            self._source_offset(end, raw_end),
        )

    def _source_offset(self, point: dict[str, Any], fallback: int) -> int:
        line = point.get("line")
        column = point.get("column")
        if not isinstance(line, int) or not isinstance(column, int) or line <= 0:
            return fallback
        key = (line, column)
        cached = self.source_offset_cache.get(key)
        if cached is not None:
            return cached
        if line > len(self.source_line_starts):
            return fallback
        line_start = self.source_line_starts[line - 1]
        index = line_start
        utf16_column = 0
        while index < len(self.source_content) and utf16_column < column:
            char = self.source_content[index]
            if char in "\r\n\u2028\u2029":
                break
            utf16_column += 2 if ord(char) > 0xFFFF else 1
            index += 1
        if utf16_column != column:
            return fallback
        self.source_offset_cache[key] = index
        return index

    def _range_start(self, node: dict[str, Any]) -> int:
        return self._node_range(node)[0]


def _static_property_name(node: dict[str, Any]) -> str | None:
    key = node.get("key")
    if not isinstance(key, dict):
        return None
    if key.get("type") == "Identifier" and not node.get("computed"):
        name = key.get("name")
        return name if isinstance(name, str) else None
    if key.get("type") == "Literal":
        value = key.get("value")
        return value if isinstance(value, str) else None
    return None


def _allows_legacy_storage(candidate: StaticStringCandidate) -> bool:
    return candidate.property_name in {"storageBucket", "storage_bucket"}


def _utf16_second_unit_offsets(source: str) -> array[int]:
    second_units = array("I")
    coordinate_offset = 0
    for char in source:
        if ord(char) > 0xFFFF:
            second_units.append(coordinate_offset + 1)
            coordinate_offset += 2
        else:
            coordinate_offset += 1
    return second_units


def _coordinate_offset_to_index(
    source_length: int,
    offset: int,
    *,
    utf16_second_units: Sequence[int] | None,
) -> int | None:
    if offset < 0:
        return None
    if utf16_second_units is None:
        return offset if offset <= source_length else None
    insertion = bisect_left(utf16_second_units, offset)
    if insertion < len(utf16_second_units) and utf16_second_units[insertion] == offset:
        return None
    codepoint_offset = offset - insertion
    return codepoint_offset if codepoint_offset <= source_length else None


def _authenticated_semantic_scalar_work(value: Any) -> int:
    if isinstance(value, str):
        size = len(value.encode("utf-8", errors="surrogatepass"))
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        size = len(repr(value))
    else:
        size = 0
    return 1 + size // 64


def _authenticated_ast_semantic_digest(
    ast: dict[str, Any],
    *,
    source: str,
    max_work: int,
    exclude_root_authority_markers: bool,
    utf16_second_units: Sequence[int] | None = None,
) -> _AuthorityFingerprint:
    """Hash canonical coordinates while preserving syntax-graph reference topology."""

    digest = hashlib.sha256()
    root_identity = id(ast)
    coordinate_space = authoritative_ast_source_coordinate_space(ast)
    if coordinate_space is None:
        return _AuthorityFingerprint("", 0, "invalid_structure")
    coordinate_index = (
        utf16_second_units
        if coordinate_space == "utf16_code_unit" and utf16_second_units is not None
        else (_utf16_second_unit_offsets(source) if coordinate_space == "utf16_code_unit" else None)
    )

    def codepoint_offset(offset: Any) -> int | None:
        if type(offset) is not int:
            return None
        return _coordinate_offset_to_index(
            len(source),
            offset,
            utf16_second_units=coordinate_index,
        )

    def canonical_range(value: Any) -> list[int] | None:
        if not isinstance(value, list) or len(value) != 2:
            return None
        start = codepoint_offset(value[0])
        end = codepoint_offset(value[1])
        if start is None or end is None or start > end:
            return None
        return [start, end]

    work = 0
    main_seen: dict[int, int] = {}
    main_active: set[int] = set()
    stack: list[
        tuple[
            str,
            Any,
            dict[int, int],
            set[int],
        ]
    ] = [("value", ast, main_seen, main_active)]

    def charge(units: int) -> bool:
        nonlocal work
        work += units
        return work <= max_work

    while stack:
        action, current, seen, active = stack.pop()
        if action == "dict_next":
            iterator, identity, projection_boundary = current
            try:
                key, value = next(iterator)
            except StopIteration:
                active.remove(identity)
                digest.update(b"}")
                continue
            if not charge(_authenticated_semantic_scalar_work(key)):
                return _AuthorityFingerprint("", work, "work_cap")
            encoded_key = key.encode("utf-8", errors="surrogatepass")
            digest.update(b"K" + str(len(encoded_key)).encode("ascii") + b":")
            digest.update(encoded_key)
            stack.append(
                (
                    "dict_next",
                    (iterator, identity, projection_boundary),
                    seen,
                    active,
                )
            )
            child_seen = seen
            if projection_boundary and key == "securityProjections":
                # Tree-sitter projections deliberately share their payload with the
                # syntax tree. JSON persistence copies that payload, so the boundary
                # has its own topology namespace while aliases inside it remain exact.
                child_seen = {}
            stack.append(
                (
                    "range" if key == "range" else "value",
                    value,
                    child_seen,
                    active,
                )
            )
            continue
        if action == "list_next":
            iterator, identity = current
            try:
                index, value = next(iterator)
            except StopIteration:
                active.remove(identity)
                digest.update(b"]")
                continue
            digest.update(f"I{index};".encode("ascii"))
            stack.append(("list_next", (iterator, identity), seen, active))
            stack.append(("value", value, seen, active))
            continue
        if action == "range":
            if not charge(_authenticated_semantic_scalar_work(current)):
                return _AuthorityFingerprint("", work, "work_cap")
            if type(current) is not list:
                return _AuthorityFingerprint("", work, "invalid_structure")
            identity = id(current)
            if identity in active:
                return _AuthorityFingerprint("", work, "cycle")
            reference = seen.get(identity)
            if reference is not None:
                digest.update(f"R{reference};".encode("ascii"))
                continue
            canonical = canonical_range(current)
            if canonical is None:
                return _AuthorityFingerprint("", work, "invalid_structure")
            if len(canonical) > max_work - work:
                return _AuthorityFingerprint("", max_work + 1, "work_cap")
            seen[identity] = len(seen)
            active.add(identity)
            digest.update(b"L2[")
            for index, value in enumerate(canonical):
                if not charge(_authenticated_semantic_scalar_work(value)):
                    return _AuthorityFingerprint("", work, "work_cap")
                digest.update(f"I{index};I{value};".encode("ascii"))
            active.remove(identity)
            digest.update(b"]")
            continue

        if not charge(_authenticated_semantic_scalar_work(current)):
            return _AuthorityFingerprint("", work, "work_cap")
        if type(current) is dict:
            identity = id(current)
            if identity in active:
                return _AuthorityFingerprint("", work, "cycle")
            reference = seen.get(identity)
            if reference is not None:
                digest.update(f"R{reference};".encode("ascii"))
                continue
            if not all(type(key) is str for key in current):
                return _AuthorityFingerprint("", work, "invalid_structure")
            excluded_keys = {"loc"}
            if identity == root_identity:
                excluded_keys.update(
                    (
                        AST_SOURCE_COORDINATE_METADATA_KEY,
                        AST_STRUCTURAL_SHA256_METADATA_KEY,
                    )
                )
                if exclude_root_authority_markers:
                    excluded_keys.update(("partial", "regex_fallback"))
            key_count = sum(key not in excluded_keys for key in current)
            if key_count > max_work - work:
                return _AuthorityFingerprint("", max_work + 1, "work_cap")
            keys = sorted(key for key in current if key not in excluded_keys)
            seen[identity] = len(seen)
            active.add(identity)
            digest.update(f"D{len(keys)}{{".encode("ascii"))
            stack.append(
                (
                    "dict_next",
                    (
                        iter(
                            zip(
                                keys,
                                map(current.__getitem__, keys),
                                strict=True,
                            )
                        ),
                        identity,
                        current.get("type") == "JSXElement",
                    ),
                    seen,
                    active,
                )
            )
            continue
        if type(current) is list:
            identity = id(current)
            if identity in active:
                return _AuthorityFingerprint("", work, "cycle")
            reference = seen.get(identity)
            if reference is not None:
                digest.update(f"R{reference};".encode("ascii"))
                continue
            if len(current) > max_work - work:
                return _AuthorityFingerprint("", max_work + 1, "work_cap")
            seen[identity] = len(seen)
            active.add(identity)
            digest.update(f"L{len(current)}[".encode("ascii"))
            stack.append(
                (
                    "list_next",
                    (iter(enumerate(current)), identity),
                    seen,
                    active,
                )
            )
            continue
        if current is None:
            digest.update(b"N;")
        elif type(current) is bool and current:
            digest.update(b"B1;")
        elif type(current) is bool:
            digest.update(b"B0;")
        elif type(current) is str:
            encoded = current.encode("utf-8", errors="surrogatepass")
            digest.update(b"S" + str(len(encoded)).encode("ascii") + b":")
            digest.update(encoded)
        elif type(current) is int:
            digest.update(f"I{current};".encode("ascii"))
        elif type(current) is float and math.isfinite(current):
            digest.update(f"F{repr(current)};".encode("ascii"))
        else:
            return _AuthorityFingerprint("", work, "invalid_structure")

    return _AuthorityFingerprint(digest.hexdigest(), work, None)


_AUTHENTICATED_PROJECTION_AGREEMENT_ROOT_METADATA = frozenset(
    {
        "errors",
        "parse_completeness",
        "parser_capability",
        "sourceType",
        "source_language",
    }
)


def _authenticated_projection_agreement_digest(
    candidate_ast: dict[str, Any],
    *,
    source: str,
) -> _AuthorityFingerprint:
    normalized_root = {
        key: value
        for key, value in candidate_ast.items()
        if key not in _AUTHENTICATED_PROJECTION_AGREEMENT_ROOT_METADATA
    }
    return _authenticated_ast_semantic_digest(
        normalized_root,
        source=source,
        max_work=_MAX_AUTHENTICATED_REPARSE_GRAPH_WORK,
        exclude_root_authority_markers=True,
    )


def _authenticated_reparse_validated_stream_fingerprint(
    graph: Any,
    *,
    max_work: int = _MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_WORK,
    max_bytes: int = _MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_BYTES,
) -> _FastGraphFingerprint:
    """Stream one exact-built-in graph without invoking graph-defined protocols."""
    if max_work < 0 or max_bytes < 0:
        return _FastGraphFingerprint("", 0, 0, "invalid_structure")
    writer = _BoundedFingerprintWriter(max_bytes=max_bytes)
    pickler = _ValidatedFingerprintPickler(writer, max_work=max_work)
    try:
        pickler.dump(graph)
    except _FastFingerprintWorkCapError as exc:
        return _FastGraphFingerprint("", exc.work, writer.encoded_bytes, "work_cap")
    except _FastFingerprintByteCapError as exc:
        return _FastGraphFingerprint("", pickler.work, exc.encoded_bytes, "byte_cap")
    except (
        _FastFingerprintInvalidStructureError,
        pickle.PickleError,
        MemoryError,
        OverflowError,
        RecursionError,
        RuntimeError,
        TypeError,
        ValueError,
    ):
        return _FastGraphFingerprint(
            "",
            pickler.work,
            writer.encoded_bytes,
            "invalid_structure",
        )

    return _FastGraphFingerprint(
        writer.hexdigest(),
        pickler.work,
        writer.encoded_bytes,
        None,
    )


def _authenticated_reparse_fast_fingerprint(
    raw_ast: dict[str, Any],
    *,
    max_work: int = _MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_WORK,
    max_bytes: int = _MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_BYTES,
) -> _FastGraphFingerprint:
    """Return a bounded alias-sensitive cache key, never an authority seal."""
    fingerprint, _snapshot = _authenticated_reparse_fast_snapshot(
        raw_ast,
        max_work=max_work,
        max_bytes=max_bytes,
    )
    return fingerprint


def _authenticated_reparse_fast_snapshot(
    raw_ast: dict[str, Any],
    *,
    max_work: int = _MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_WORK,
    max_bytes: int = _MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_BYTES,
) -> tuple[_FastGraphFingerprint, dict[str, Any] | None]:
    snapshot_out: list[dict[str, Any] | None] = [None]
    try:
        fingerprint = _authenticated_reparse_fast_fingerprint_impl(
            raw_ast,
            max_work=max_work,
            max_bytes=max_bytes,
            snapshot_out=snapshot_out,
        )
    except _FastFingerprintByteCapError as exc:
        fingerprint = _FastGraphFingerprint("", 0, exc.encoded_bytes, "byte_cap")
    except (
        pickle.PickleError,
        MemoryError,
        OverflowError,
        RecursionError,
        RuntimeError,
        TypeError,
        ValueError,
    ):
        fingerprint = _FastGraphFingerprint("", 0, 0, "invalid_structure")
    return fingerprint, snapshot_out[0]


def _authenticated_reparse_fast_fingerprint_impl(
    raw_ast: dict[str, Any],
    *,
    max_work: int,
    max_bytes: int,
    snapshot_out: list[dict[str, Any] | None],
) -> _FastGraphFingerprint:
    if type(raw_ast) is not dict or max_work < 0 or max_bytes < 0:
        return _FastGraphFingerprint("", 0, 0, "invalid_structure")
    if len(raw_ast) > max_work:
        return _FastGraphFingerprint("", max_work + 1, 0, "work_cap")
    root_entry_floor = 16 + 16 * len(raw_ast)
    if root_entry_floor > max_bytes:
        return _FastGraphFingerprint("", 0, root_entry_floor, "byte_cap")
    work = 0
    encoded_upper_bound = 0

    def charge(
        work_delta: int,
        byte_delta: int,
    ) -> _FastGraphFingerprintReason | None:
        nonlocal work, encoded_upper_bound
        work += work_delta
        if work > max_work:
            return "work_cap"
        encoded_upper_bound += byte_delta
        if encoded_upper_bound > max_bytes:
            return "byte_cap"
        return None

    holder: list[Any] = [None]
    memo: dict[int, dict[str, Any] | list[Any]] = {}
    active: set[int] = set()
    stack: list[tuple[str, Any, dict[str, Any] | list[Any], str | int]] = [
        ("value", raw_ast, holder, 0)
    ]

    def assign(
        owner: dict[str, Any] | list[Any],
        key: str | int,
        value: Any,
    ) -> None:
        if type(owner) is list and type(key) is int:
            owner[key] = value
            return
        if type(owner) is dict and type(key) is str:
            owner[key] = value
            return
        raise TypeError("invalid detached snapshot assignment")

    while stack:
        action, current, owner, owner_key = stack.pop()
        if action == "exit":
            active.remove(id(current))
            continue
        if type(current) is dict:
            identity = id(current)
            if identity in active:
                return _FastGraphFingerprint("", work, encoded_upper_bound, "invalid_structure")
            if identity in memo:
                reason = charge(1, 16)
                if reason is not None:
                    return _FastGraphFingerprint("", work, encoded_upper_bound, reason)
                assign(owner, owner_key, memo[identity])
                continue
            reason = charge(1, 16)
            if reason is not None:
                return _FastGraphFingerprint("", work, encoded_upper_bound, reason)
            items: list[tuple[str, Any]] = []
            for key, value in current.items():
                if type(key) is not str:
                    return _FastGraphFingerprint(
                        "",
                        work,
                        encoded_upper_bound,
                        "invalid_structure",
                    )
                reason = charge(2 + len(key), 32 + 12 * len(key))
                if reason is not None:
                    return _FastGraphFingerprint("", work, encoded_upper_bound, reason)
                items.append((key, value))
            snapshot_dict = dict(items)
            memo[identity] = snapshot_dict
            assign(owner, owner_key, snapshot_dict)
            active.add(identity)
            stack.append(("exit", current, owner, owner_key))
            for key, value in reversed(items):
                stack.append(("value", value, snapshot_dict, key))
            continue
        if type(current) is list:
            identity = id(current)
            if identity in active:
                return _FastGraphFingerprint("", work, encoded_upper_bound, "invalid_structure")
            if identity in memo:
                reason = charge(1, 16)
                if reason is not None:
                    return _FastGraphFingerprint("", work, encoded_upper_bound, reason)
                assign(owner, owner_key, memo[identity])
                continue
            reason = charge(1, 16)
            if reason is not None:
                return _FastGraphFingerprint("", work, encoded_upper_bound, reason)
            values: list[Any] = []
            for value in current:
                reason = charge(1, 8)
                if reason is not None:
                    return _FastGraphFingerprint("", work, encoded_upper_bound, reason)
                values.append(value)
            snapshot_list = values.copy()
            memo[identity] = snapshot_list
            assign(owner, owner_key, snapshot_list)
            active.add(identity)
            stack.append(("exit", current, owner, owner_key))
            for index in range(len(values) - 1, -1, -1):
                stack.append(("value", values[index], snapshot_list, index))
            continue
        if current is None:
            reason = charge(1, 8)
        elif type(current) is bool:
            reason = charge(1, 8)
        elif type(current) is str:
            reason = charge(1 + len(current), 16 + 12 * len(current))
        elif type(current) is int:
            reason = charge(1, 16 + max(1, (abs(current).bit_length() + 7) // 8))
        elif type(current) is float and math.isfinite(current):
            reason = charge(1, 16)
        else:
            return _FastGraphFingerprint("", work, encoded_upper_bound, "invalid_structure")
        if reason is not None:
            return _FastGraphFingerprint("", work, encoded_upper_bound, reason)

    # The detached exact-built-in graph closes the pre-key validation-to-Pickle
    # mutation gap. Post-use validation streams the live graph through the
    # hardened Pickler before any cached verdict can return.
    root = holder[0]
    if type(root) is not dict:
        return _FastGraphFingerprint("", work, encoded_upper_bound, "invalid_structure")
    writer = _BoundedFingerprintWriter(max_bytes=max_bytes)
    pickle.Pickler(writer, protocol=5, fix_imports=False).dump(root)
    snapshot_out[0] = root
    return _FastGraphFingerprint(
        writer.hexdigest(),
        work,
        writer.encoded_bytes,
        None,
    )


def _authenticated_reparse_hints(
    raw_ast: dict[str, Any],
    context: AnalysisContext,
) -> tuple[LanguageHint | None, ...]:
    file_hint = language_hint_from_path(context.file_url)
    source_language = raw_ast.get("source_language")
    source_hint: LanguageHint | None = None
    if source_language == "javascript":
        source_hint = "javascript"
    elif source_language == "jsx":
        source_hint = "jsx"
    elif source_language == "typescript":
        source_hint = "typescript"
    elif source_language == "tsx":
        source_hint = "tsx"
    hints: list[LanguageHint | None] = []
    if source_hint is not None:
        hints.append(source_hint)
    else:
        hints.append(None)
    if file_hint not in hints:
        hints.append(file_hint)
    if None not in hints:
        hints.append(None)
    return tuple(hints)


_AuthenticatedReparseFastKey = tuple[tuple[str, object], ...]
_AuthenticatedReparseCacheKey = tuple[tuple[str, object], ...]
_AuthenticatedProjectionLookup = Literal["miss", "valid", "invalid"]


def _authenticated_reparse_fast_key(
    raw_ast: dict[str, Any],
    context: AnalysisContext,
    ir: IntermediateRepresentation,
    *,
    fast_fingerprint: _FastGraphFingerprint,
    source_digest: str,
    source_byte_length: int,
    hints: tuple[LanguageHint | None, ...],
) -> _AuthenticatedReparseFastKey | None:
    if ir.raw_ast is not raw_ast:
        return None
    return (
        ("cache_version", _AUTHENTICATED_REPARSE_CACHE_VERSION),
        ("fast_fingerprint_version", _AUTHENTICATED_REPARSE_FAST_FINGERPRINT_VERSION),
        ("codec_version", JS_STRING_CODEC_VERSION),
        ("source_sha256", source_digest),
        ("source_byte_length", source_byte_length),
        ("sealed_source_sha256", raw_ast.get(AST_SOURCE_SHA256_METADATA_KEY)),
        ("context_file_hash", context.file_hash),
        ("ir_file_hash", ir.file_hash),
        ("ir_partial", ir.partial),
        ("language_hints", hints),
        ("sealed_structural_sha256", raw_ast.get(AST_STRUCTURAL_SHA256_METADATA_KEY)),
        ("graph_sha256", fast_fingerprint.digest),
        ("graph_work", fast_fingerprint.work),
        ("graph_encoded_bytes", fast_fingerprint.encoded_bytes),
        ("graph_reason", fast_fingerprint.reason),
        ("source_byte_cap", _MAX_AUTHENTICATED_REPARSE_SOURCE_BYTES),
        ("graph_work_cap", _MAX_AUTHENTICATED_REPARSE_GRAPH_WORK),
        ("fast_work_cap", _MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_WORK),
        ("fast_byte_cap", _MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_BYTES),
        ("ast_node_cap", _MAX_STATIC_AST_NODES),
        ("ast_structural_work_cap", _MAX_STATIC_AUTHORITY_WORK),
        ("parser_identity", id(parse_js)),
    )


def _authenticated_reparse_fast_inputs_match(
    raw_ast: dict[str, Any],
    context: AnalysisContext,
    ir: IntermediateRepresentation,
    *,
    source: str,
    expected_fast_key: _AuthenticatedReparseFastKey,
    expected_fingerprint: _FastGraphFingerprint,
    source_digest: str,
    source_byte_length: int,
) -> bool:
    if context.source_content != source:
        return False
    post_fingerprint = _authenticated_reparse_validated_stream_fingerprint(raw_ast)
    if (
        post_fingerprint.reason is not None
        or post_fingerprint.digest != expected_fingerprint.digest
        or post_fingerprint.encoded_bytes != expected_fingerprint.encoded_bytes
    ):
        return False
    post_key = _authenticated_reparse_fast_key(
        raw_ast,
        context,
        ir,
        fast_fingerprint=expected_fingerprint,
        source_digest=source_digest,
        source_byte_length=source_byte_length,
        hints=_authenticated_reparse_hints(raw_ast, context),
    )
    return post_key == expected_fast_key


def _authenticated_reparse_cache_key(
    *,
    fast_key: _AuthenticatedReparseFastKey,
    fingerprint: _AuthorityFingerprint,
    structure_digest_matches: bool,
) -> _AuthenticatedReparseCacheKey:
    # The full canonical graph fingerprint is a strict superset of every
    # securityProjections subtree and therefore invalidates on any projection edit.
    return (
        ("fast_lookup_key", fast_key),
        ("projection_superset_sha256", fingerprint.digest),
        ("structural_work", fingerprint.work),
        ("structural_reason", fingerprint.reason),
        ("exclude_root_authority_markers", structure_digest_matches),
    )


def _authenticated_reparse_cached_reason(
    context: AnalysisContext,
    ir: IntermediateRepresentation,
    cache_key: _AuthenticatedReparseCacheKey,
) -> tuple[bool, str | None]:
    for owner in (context, ir):
        cached = owner.__dict__.get(_AUTHENTICATED_REPARSE_CACHE_ATTRIBUTE)
        if (
            isinstance(cached, tuple)
            and len(cached) == 2
            and cached[0] == cache_key
            and (cached[1] is None or isinstance(cached[1], str))
        ):
            context.__dict__[_AUTHENTICATED_REPARSE_CACHE_ATTRIBUTE] = cached
            ir.__dict__[_AUTHENTICATED_REPARSE_CACHE_ATTRIBUTE] = cached
            return True, cached[1]
    return False, None


def _authenticated_reparse_fast_cached_reason(
    context: AnalysisContext,
    ir: IntermediateRepresentation,
    fast_key: _AuthenticatedReparseFastKey,
) -> tuple[bool, str | None]:
    expected = ("fast_lookup_key", fast_key)
    for owner in (context, ir):
        cached = owner.__dict__.get(_AUTHENTICATED_REPARSE_CACHE_ATTRIBUTE)
        if (
            isinstance(cached, tuple)
            and len(cached) == 2
            and isinstance(cached[0], tuple)
            and bool(cached[0])
            and cached[0][0] == expected
            and (cached[1] is None or isinstance(cached[1], str))
        ):
            context.__dict__[_AUTHENTICATED_REPARSE_CACHE_ATTRIBUTE] = cached
            ir.__dict__[_AUTHENTICATED_REPARSE_CACHE_ATTRIBUTE] = cached
            return True, cached[1]
    return False, None


def _clear_authenticated_reparse_cache(
    context: AnalysisContext,
    ir: IntermediateRepresentation,
) -> None:
    for owner in (context, ir):
        owner.__dict__.pop(_AUTHENTICATED_REPARSE_CACHE_ATTRIBUTE, None)
        owner.__dict__.pop(_AUTHENTICATED_REPARSE_PROJECTION_CACHE_ATTRIBUTE, None)


def _authenticated_reparse_inputs_match(
    raw_ast: dict[str, Any],
    context: AnalysisContext,
    ir: IntermediateRepresentation,
    *,
    source: str,
    expected_cache_key: _AuthenticatedReparseCacheKey,
) -> bool:
    if ir.raw_ast is not raw_ast or context.source_content != source:
        return False
    current_payload = context.source_content.encode("utf-8", errors="surrogatepass")
    if len(current_payload) > _MAX_AUTHENTICATED_REPARSE_SOURCE_BYTES:
        return False
    current_fingerprint = _static_atob_cache_fingerprint(raw_ast)
    sealed_structure_digest = raw_ast.get(AST_STRUCTURAL_SHA256_METADATA_KEY)
    structure_digest_matches = (
        isinstance(sealed_structure_digest, str)
        and sealed_structure_digest == current_fingerprint.digest
    )
    current_hints = _authenticated_reparse_hints(raw_ast, context)
    current_fast_key = _authenticated_reparse_fast_key(
        raw_ast,
        context,
        ir,
        fast_fingerprint=_authenticated_reparse_fast_fingerprint(raw_ast),
        source_digest=hashlib.sha256(current_payload).hexdigest(),
        source_byte_length=len(current_payload),
        hints=current_hints,
    )
    if current_fast_key is None:
        return False
    current_key = _authenticated_reparse_cache_key(
        fast_key=current_fast_key,
        fingerprint=current_fingerprint,
        structure_digest_matches=structure_digest_matches,
    )
    return current_key == expected_cache_key


def _authenticated_projection_from_candidate(
    candidate_ast: dict[str, Any],
    *,
    source: str,
    candidate_digest: _AuthorityFingerprint,
    exclude_root_authority_markers: bool,
) -> _AuthenticatedReparseProjection | None:
    snapshot_fingerprint, detached_ast = _authenticated_reparse_fast_snapshot(
        candidate_ast,
        max_work=_MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_WORK,
        max_bytes=_MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_BYTES,
    )
    if snapshot_fingerprint.reason is not None or detached_ast is None:
        return None
    detached_digest = _authenticated_ast_semantic_digest(
        detached_ast,
        source=source,
        max_work=_MAX_AUTHENTICATED_REPARSE_GRAPH_WORK,
        exclude_root_authority_markers=exclude_root_authority_markers,
    )
    if detached_digest.reason is not None or detached_digest.digest != candidate_digest.digest:
        return None
    return _AuthenticatedReparseProjection(
        detached_ast,
        detached_digest.digest,
        snapshot_fingerprint,
        exclude_root_authority_markers=exclude_root_authority_markers,
    )


def _authenticated_reparse_cached_projection(
    raw_ast: dict[str, Any],
    context: AnalysisContext,
    ir: IntermediateRepresentation,
    *,
    source: str,
    cache_key: _AuthenticatedReparseCacheKey,
) -> tuple[_AuthenticatedProjectionLookup, dict[str, Any] | None]:
    for owner in (context, ir):
        if _AUTHENTICATED_REPARSE_PROJECTION_CACHE_ATTRIBUTE not in owner.__dict__:
            continue
        cached = owner.__dict__.get(_AUTHENTICATED_REPARSE_PROJECTION_CACHE_ATTRIBUTE)
        if not (
            isinstance(cached, tuple)
            and len(cached) == 2
            and cached[0] == cache_key
            and isinstance(cached[1], _AuthenticatedReparseProjection)
        ):
            _clear_authenticated_reparse_cache(context, ir)
            return "invalid", None
        projection = cached[1]
        candidate_ast = projection._candidate_ast
        if not isinstance(candidate_ast, dict) or not _authenticated_reparse_inputs_match(
            raw_ast,
            context,
            ir,
            source=source,
            expected_cache_key=cache_key,
        ):
            _clear_authenticated_reparse_cache(context, ir)
            return "invalid", None
        candidate_fingerprint = _authenticated_reparse_validated_stream_fingerprint(
            candidate_ast,
            max_work=_MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_WORK,
            max_bytes=_MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_BYTES,
        )
        if candidate_fingerprint != projection._candidate_fingerprint:
            _clear_authenticated_reparse_cache(context, ir)
            return "invalid", None
        candidate_digest = _authenticated_ast_semantic_digest(
            candidate_ast,
            source=source,
            max_work=_MAX_AUTHENTICATED_REPARSE_GRAPH_WORK,
            exclude_root_authority_markers=(projection._exclude_root_authority_markers),
        )
        if (
            candidate_digest.reason is not None
            or candidate_digest.digest != projection._candidate_digest
        ):
            _clear_authenticated_reparse_cache(context, ir)
            return "invalid", None
        context.__dict__[_AUTHENTICATED_REPARSE_PROJECTION_CACHE_ATTRIBUTE] = cached
        ir.__dict__[_AUTHENTICATED_REPARSE_PROJECTION_CACHE_ATTRIBUTE] = cached
        return "valid", candidate_ast
    return "miss", None


def _publish_authenticated_reparse_projection(
    raw_ast: dict[str, Any],
    context: AnalysisContext,
    ir: IntermediateRepresentation,
    *,
    source: str,
    cache_key: _AuthenticatedReparseCacheKey,
    projection: _AuthenticatedReparseProjection,
) -> dict[str, Any] | None:
    lookup, cached_ast = _authenticated_reparse_cached_projection(
        raw_ast,
        context,
        ir,
        source=source,
        cache_key=cache_key,
    )
    if lookup == "valid":
        return cached_ast
    if lookup == "invalid" or not _authenticated_reparse_inputs_match(
        raw_ast,
        context,
        ir,
        source=source,
        expected_cache_key=cache_key,
    ):
        _clear_authenticated_reparse_cache(context, ir)
        return None
    entry = (cache_key, projection)
    context.__dict__[_AUTHENTICATED_REPARSE_PROJECTION_CACHE_ATTRIBUTE] = entry
    ir.__dict__[_AUTHENTICATED_REPARSE_PROJECTION_CACHE_ATTRIBUTE] = entry
    return projection._candidate_ast


def _authenticated_source_reparse_reason(
    raw_ast: dict[str, Any],
    context: AnalysisContext,
    *,
    ir: IntermediateRepresentation,
    source: str,
    fast_key: _AuthenticatedReparseFastKey,
    fingerprint: _AuthorityFingerprint,
    source_digest: str,
    source_byte_length: int,
    structure_digest_matches: bool,
    raw_utf16_second_units: Sequence[int] | None,
) -> str | None:
    hints = _authenticated_reparse_hints(raw_ast, context)
    exclude_root_authority_markers = structure_digest_matches
    cache_key = _authenticated_reparse_cache_key(
        fast_key=fast_key,
        fingerprint=fingerprint,
        structure_digest_matches=structure_digest_matches,
    )
    lock_index = int(source_digest[:16], 16) % _AUTHENTICATED_REPARSE_LOCK_STRIPES

    def resolve() -> str | None:
        cache_hit, cached_reason = _authenticated_reparse_cached_reason(
            context,
            ir,
            cache_key,
        )
        if cache_hit:
            return cached_reason

        def finish(
            reason: str | None,
            projection: _AuthenticatedReparseProjection | None = None,
        ) -> str | None:
            if not _authenticated_reparse_inputs_match(
                raw_ast,
                context,
                ir,
                source=source,
                expected_cache_key=cache_key,
            ):
                _clear_authenticated_reparse_cache(context, ir)
                return "authenticated_reparse_input_changed"
            late_hit, late_reason = _authenticated_reparse_cached_reason(
                context,
                ir,
                cache_key,
            )
            if late_hit:
                if projection is not None:
                    _publish_authenticated_reparse_projection(
                        raw_ast,
                        context,
                        ir,
                        source=source,
                        cache_key=cache_key,
                        projection=projection,
                    )
                return late_reason
            if projection is not None:
                published = _publish_authenticated_reparse_projection(
                    raw_ast,
                    context,
                    ir,
                    source=source,
                    cache_key=cache_key,
                    projection=projection,
                )
                if published is None:
                    return "authenticated_reparse_input_changed"
            else:
                context.__dict__.pop(
                    _AUTHENTICATED_REPARSE_PROJECTION_CACHE_ATTRIBUTE,
                    None,
                )
                ir.__dict__.pop(
                    _AUTHENTICATED_REPARSE_PROJECTION_CACHE_ATTRIBUTE,
                    None,
                )
            entry = (cache_key, reason)
            context.__dict__[_AUTHENTICATED_REPARSE_CACHE_ATTRIBUTE] = entry
            ir.__dict__[_AUTHENTICATED_REPARSE_CACHE_ATTRIBUTE] = entry
            return reason

        raw_digest = _authenticated_ast_semantic_digest(
            raw_ast,
            source=source,
            max_work=_MAX_AUTHENTICATED_REPARSE_GRAPH_WORK,
            exclude_root_authority_markers=exclude_root_authority_markers,
            utf16_second_units=raw_utf16_second_units,
        )
        work = raw_digest.work
        if raw_digest.reason == "work_cap":
            return finish("authenticated_reparse_graph_work_cap")
        if raw_digest.reason is not None:
            return finish("coordinate_ast_structure_invalid")

        valid_candidate = False
        retained_projection: _AuthenticatedReparseProjection | None = None
        retained_agreement_digest: str | None = None
        projection_unavailable = False
        for hint in hints:
            try:
                parsed = parse_js(
                    source,
                    language_hint=hint,
                )
            except Exception:
                continue
            if not parsed.success or not isinstance(parsed.ast, dict):
                continue
            remaining = _MAX_AUTHENTICATED_REPARSE_GRAPH_WORK - work
            if remaining <= 0:
                return finish("authenticated_reparse_graph_work_cap")
            candidate_digest = _authenticated_ast_semantic_digest(
                parsed.ast,
                source=source,
                max_work=remaining,
                exclude_root_authority_markers=exclude_root_authority_markers,
            )
            work += candidate_digest.work
            if candidate_digest.reason == "work_cap":
                return finish("authenticated_reparse_graph_work_cap")
            if candidate_digest.reason is not None:
                continue
            valid_candidate = True
            if candidate_digest.digest == raw_digest.digest:
                return finish(None)

            agreement_digest = _authenticated_projection_agreement_digest(
                parsed.ast,
                source=source,
            )
            projection = (
                _authenticated_projection_from_candidate(
                    parsed.ast,
                    source=source,
                    candidate_digest=candidate_digest,
                    exclude_root_authority_markers=exclude_root_authority_markers,
                )
                if agreement_digest.reason is None and not parsed.partial
                else None
            )
            if projection is None:
                projection_unavailable = True
                retained_projection = None
                continue
            if retained_agreement_digest is None and not projection_unavailable:
                retained_agreement_digest = agreement_digest.digest
                retained_projection = projection
            elif agreement_digest.digest != retained_agreement_digest:
                projection_unavailable = True
                retained_projection = None

        reason = (
            "coordinate_ast_structure_invalid"
            if valid_candidate
            else "authenticated_reparse_failed"
        )
        return finish(
            reason,
            retained_projection if not projection_unavailable else None,
        )

    with _AUTHENTICATED_REPARSE_LOCKS[lock_index]:
        return resolve()


def _authenticated_source_reparse_projection(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
) -> dict[str, Any] | None:
    raw_ast = ir.raw_ast
    source = context.source_content
    if not isinstance(raw_ast, dict) or not isinstance(source, str):
        return None
    source_payload = source.encode("utf-8", errors="surrogatepass")
    source_byte_length = len(source_payload)
    if source_byte_length > _MAX_AUTHENTICATED_REPARSE_SOURCE_BYTES:
        return None
    source_digest = hashlib.sha256(source_payload).hexdigest()
    sealed_source_digest = raw_ast.get(AST_SOURCE_SHA256_METADATA_KEY)
    if sealed_source_digest != source_digest:
        return None
    lock_index = int(source_digest[:16], 16) % _AUTHENTICATED_REPARSE_LOCK_STRIPES

    with _AUTHENTICATED_REPARSE_LOCKS[lock_index]:
        hints = _authenticated_reparse_hints(raw_ast, context)
        fast_fingerprint, fast_snapshot = _authenticated_reparse_fast_snapshot(
            raw_ast,
            max_work=_MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_WORK,
            max_bytes=_MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_BYTES,
        )
        if fast_fingerprint.reason is not None or fast_snapshot is None:
            return None
        fast_key = _authenticated_reparse_fast_key(
            raw_ast,
            context,
            ir,
            fast_fingerprint=fast_fingerprint,
            source_digest=source_digest,
            source_byte_length=source_byte_length,
            hints=hints,
        )
        fingerprint = _static_atob_cache_fingerprint(raw_ast)
        if fast_key is None or fingerprint.reason is not None:
            return None
        sealed_structure_digest = raw_ast.get(AST_STRUCTURAL_SHA256_METADATA_KEY)
        structure_digest_matches = (
            isinstance(sealed_structure_digest, str)
            and sealed_structure_digest == fingerprint.digest
        )
        cache_key = _authenticated_reparse_cache_key(
            fast_key=fast_key,
            fingerprint=fingerprint,
            structure_digest_matches=structure_digest_matches,
        )
        lookup, candidate_ast = _authenticated_reparse_cached_projection(
            raw_ast,
            context,
            ir,
            source=source,
            cache_key=cache_key,
        )
        if lookup == "valid":
            return candidate_ast
        if lookup == "invalid":
            return None
        verdict_hit, _reason = _authenticated_reparse_cached_reason(
            context,
            ir,
            cache_key,
        )
        if verdict_hit:
            return None

        try:
            parsed = parse_js(source, language_hint=hints[0])
        except Exception:
            return None
        if parsed.partial or not parsed.success or not isinstance(parsed.ast, dict):
            return None
        candidate_digest = _authenticated_ast_semantic_digest(
            parsed.ast,
            source=source,
            max_work=_MAX_AUTHENTICATED_REPARSE_GRAPH_WORK,
            exclude_root_authority_markers=structure_digest_matches,
        )
        if candidate_digest.reason is not None:
            return None
        projection = _authenticated_projection_from_candidate(
            parsed.ast,
            source=source,
            candidate_digest=candidate_digest,
            exclude_root_authority_markers=structure_digest_matches,
        )
        if projection is None:
            return None
        return _publish_authenticated_reparse_projection(
            raw_ast,
            context,
            ir,
            source=source,
            cache_key=cache_key,
            projection=projection,
        )


def _static_source_binding_reason(
    raw_ast: dict[str, Any],
    context: AnalysisContext | None,
    *,
    ir: IntermediateRepresentation,
    source: str | None = None,
    fast_key: _AuthenticatedReparseFastKey | None = None,
    fingerprint: _AuthorityFingerprint | None = None,
    source_digest: str | None = None,
    source_byte_length: int | None = None,
) -> str | None:
    fingerprint = fingerprint or _static_atob_cache_fingerprint(raw_ast)
    if fingerprint.reason is not None:
        return fingerprint.reason
    if not raw_ast or raw_ast.get("type") != "Program":
        return "coordinate_ast_structure_invalid"
    sealed_structure_digest = raw_ast.get(AST_STRUCTURAL_SHA256_METADATA_KEY)
    if (
        not isinstance(sealed_structure_digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", sealed_structure_digest) is None
    ):
        return "coordinate_ast_structure_invalid"
    structure_digest_matches = sealed_structure_digest == fingerprint.digest
    if context is None:
        return None if structure_digest_matches else "coordinate_ast_structure_invalid"
    if source is None:
        source = context.source_content
    elif context.source_content != source:
        return "authenticated_reparse_input_changed"

    coordinates = raw_ast.get(AST_SOURCE_COORDINATE_METADATA_KEY)
    coordinate_space = authoritative_ast_source_coordinate_space(raw_ast)
    if not isinstance(coordinates, dict) or coordinate_space is None:
        return "coordinate_length_mismatch"
    codepoint_length = len(source)
    utf16_length = len(source.encode("utf-16-le")) // 2
    coordinate_length = utf16_length if coordinate_space == "utf16_code_unit" else codepoint_length
    if (
        coordinates.get("unicode_code_point_length") != codepoint_length
        or coordinates.get("utf16_code_unit_length") != utf16_length
        or coordinates.get("coordinate_unit_length") != coordinate_length
    ):
        return "coordinate_length_mismatch"

    sealed_source_digest = raw_ast.get(AST_SOURCE_SHA256_METADATA_KEY)
    source_payload = (
        source.encode("utf-8", errors="surrogatepass")
        if source_digest is None or source_byte_length is None
        else None
    )
    if source_digest is None:
        assert source_payload is not None
        current_source_digest = hashlib.sha256(source_payload).hexdigest()
    else:
        current_source_digest = source_digest
    current_source_byte_length = (
        len(source_payload)
        if source_byte_length is None and source_payload is not None
        else source_byte_length
    )
    if (
        not isinstance(sealed_source_digest, str)
        or re.fullmatch(r"[0-9a-f]{64}", sealed_source_digest) is None
        or sealed_source_digest != current_source_digest
    ):
        return "coordinate_source_mismatch"
    if (
        current_source_byte_length is None
        or current_source_byte_length > _MAX_AUTHENTICATED_REPARSE_SOURCE_BYTES
    ):
        return "authenticated_reparse_source_cap"

    hints = _authenticated_reparse_hints(raw_ast, context)
    if fast_key is None:
        fast_key = _authenticated_reparse_fast_key(
            raw_ast,
            context,
            ir,
            fast_fingerprint=_authenticated_reparse_fast_fingerprint(raw_ast),
            source_digest=current_source_digest,
            source_byte_length=current_source_byte_length,
            hints=hints,
        )
    if fast_key is None:
        return "authenticated_reparse_input_changed"
    reparse_cache_key = _authenticated_reparse_cache_key(
        fast_key=fast_key,
        fingerprint=fingerprint,
        structure_digest_matches=structure_digest_matches,
    )
    cache_hit, cached_reason = _authenticated_reparse_cached_reason(
        context,
        ir,
        reparse_cache_key,
    )
    if cache_hit:
        return cached_reason

    utf16 = coordinate_space == "utf16_code_unit"
    utf16_second_units = _utf16_second_unit_offsets(source) if utf16 else None
    line_starts = [0]
    coordinate_offset = 0
    index = 0
    while index < len(source):
        char = source[index]
        if char == "\r" and index + 1 < len(source) and source[index + 1] == "\n":
            coordinate_offset += 2
            index += 2
            line_starts.append(coordinate_offset)
            continue
        coordinate_offset += 2 if utf16 and ord(char) > 0xFFFF else 1
        index += 1
        if char in "\n\r\u2028\u2029":
            line_starts.append(coordinate_offset)

    def location_offset(point: Any) -> int | None:
        if not isinstance(point, dict):
            return None
        line = point.get("line")
        column = point.get("column")
        if (
            type(line) is not int
            or type(column) is not int
            or line <= 0
            or line > len(line_starts)
            or column < 0
        ):
            return None
        return line_starts[line - 1] + column

    iterators: list[Iterator[Any]] = [iter((raw_ast,))]
    seen_nodes: set[int] = set()
    visited = 0
    while iterators:
        try:
            current = next(iterators[-1])
        except StopIteration:
            iterators.pop()
            continue
        if not isinstance(current, dict):
            continue
        identity = id(current)
        if identity in seen_nodes:
            continue
        seen_nodes.add(identity)
        visited += 1
        if visited > _MAX_STATIC_AST_NODES:
            return "ast_node_cap"
        node_range = current.get("range")
        if node_range is not None:
            if (
                not isinstance(node_range, list)
                or len(node_range) != 2
                or type(node_range[0]) is not int
                or type(node_range[1]) is not int
                or node_range[0] < 0
                or node_range[1] < node_range[0]
                or node_range[1] > coordinate_length
            ):
                return "coordinate_source_mismatch"
            start_index = _coordinate_offset_to_index(
                len(source),
                node_range[0],
                utf16_second_units=utf16_second_units,
            )
            end_index = _coordinate_offset_to_index(
                len(source),
                node_range[1],
                utf16_second_units=utf16_second_units,
            )
            if start_index is None or end_index is None or start_index > end_index:
                return "coordinate_source_mismatch"
            location = current.get("loc")
            location_mismatch = isinstance(location, dict) and (
                location_offset(location.get("start")) != node_range[0]
                or location_offset(location.get("end")) != node_range[1]
            )
        else:
            location_mismatch = False

        node_type = current.get("type")
        if isinstance(node_type, str) and (
            node_range is None or not isinstance(current.get("loc"), dict)
        ):
            return "coordinate_ast_structure_invalid"
        if location_mismatch:
            return "coordinate_ast_structure_invalid"

        def children(
            parent: dict[str, Any] = current,
        ) -> Iterator[Any]:
            for key, value in parent.items():
                if key in {
                    "loc",
                    "range",
                    "raw",
                    AST_SOURCE_COORDINATE_METADATA_KEY,
                }:
                    continue
                if isinstance(value, dict):
                    yield value
                elif isinstance(value, list):
                    yield from (item for item in value if isinstance(item, dict))

        iterators.append(children())
    return _authenticated_source_reparse_reason(
        raw_ast,
        context,
        ir=ir,
        source=source,
        fast_key=fast_key,
        fingerprint=fingerprint,
        source_digest=current_source_digest,
        source_byte_length=current_source_byte_length,
        structure_digest_matches=structure_digest_matches,
        raw_utf16_second_units=utf16_second_units,
    )


def _static_full_authority_reason(
    ir: IntermediateRepresentation,
    raw_ast: dict[str, Any],
    context: AnalysisContext | None,
) -> str | None:
    if ir.partial or any(
        marker in raw_ast and raw_ast.get(marker) is not False
        for marker in ("partial", "regex_fallback")
    ):
        return "partial_ast_authority"
    if context is not None and context.file_hash != ir.file_hash:
        return "file_hash_mismatch"
    return None


def _static_atob_cache_fingerprint(
    raw_ast: dict[str, Any],
) -> _AuthorityFingerprint:
    structural_digest = canonical_ast_structural_digest(
        raw_ast,
        max_work=_MAX_STATIC_AUTHORITY_WORK,
    )
    reason = {
        "work_cap": "ast_work_cap",
        "cycle": "coordinate_ast_structure_invalid",
        "invalid_structure": "coordinate_ast_structure_invalid",
        None: None,
    }[structural_digest.reason]
    return _AuthorityFingerprint(
        structural_digest.sha256 or "",
        structural_digest.work,
        reason,
    )


def _static_atob_authority_work(raw_ast: dict[str, Any]) -> int:
    structural_digest = canonical_ast_structural_digest(raw_ast, max_work=None)
    if structural_digest.reason is not None:
        raise ValueError(structural_digest.reason)
    return structural_digest.work


def _public_static_analysis_without_advanced_facts(
    *,
    source_binding_valid: bool,
    source_offsets_are_utf16: bool = False,
    degraded_atob_candidates: tuple[StaticAtobCandidate, ...] = (),
) -> PublicStaticAnalysis:
    return PublicStaticAnalysis(
        source_binding_valid=source_binding_valid,
        authority_valid=False,
        candidates=(),
        atob_candidates=(),
        _degraded_atob_candidates=degraded_atob_candidates,
        blocked_atob_expression_ranges=(),
        _uncertain_atob_expression_ranges=(),
        _no_normal_completion_expression_ranges=(),
        _no_normal_completion_barriers=(),
        exact_public_expression_ranges=(),
        suppressed_literal_keys=frozenset(),
        composed_direct_literal_keys=frozenset(),
        eval_source_literal_keys=frozenset(),
        contextual_literal_matches=(),
        source_offsets_are_utf16=source_offsets_are_utf16,
    )


def _static_analyzer_hard_incomplete(analyzer: _StaticStringAnalyzer) -> bool:
    return bool(
        analyzer.ast_node_cap_hit
        or analyzer.ast_depth_cap_hit
        or analyzer.resolve_node_cap_hit
        or analyzer.resolve_depth_cap_hit
        or analyzer.resolve_output_cap_hit
        or analyzer.candidate_cap_hit
        or analyzer.atob_candidate_cap_hit
        or analyzer.atob_attempt_work_limit_hit
        or analyzer.atob_callable_attempt_work_limit_hit
        or analyzer.atob_decode_limit_hit
        or analyzer.atob_continuation_work_limit_hit
        or analyzer.degraded_replay_total_work_limit_hit
        or (analyzer.execution_graph_depth_cap_hit and not analyzer.atob_call_graph_depth_cap_hit)
        or analyzer.dynamic_with_scope_unresolved
    )


def _static_analyzer_non_ambiguity_incomplete(analyzer: _StaticStringAnalyzer) -> bool:
    return bool(
        analyzer.atob_trace_work_limit_hit
        or analyzer.atob_call_graph_depth_cap_hit
        or _static_analyzer_hard_incomplete(analyzer)
    )


def _static_analyzer_incomplete(analyzer: _StaticStringAnalyzer) -> bool:
    return bool(
        analyzer.static_atob_origin_ambiguous
        or analyzer.atob_continuation_origin_ambiguous
        or _static_analyzer_non_ambiguity_incomplete(analyzer)
    )


def public_static_analysis(
    ir: IntermediateRepresentation,
    context: AnalysisContext | None = None,
) -> PublicStaticAnalysis:
    """Return bounded static-string facts, cached per AST/context for detector parity."""
    raw_ast = ir.raw_ast or {}
    source = context.source_content if context is not None else None
    source_payload = source.encode("utf-8", errors="surrogatepass") if source is not None else None
    source_fingerprint = (
        hashlib.sha256(source_payload).hexdigest() if source_payload is not None else None
    )
    source_byte_length = len(source_payload) if source_payload is not None else None
    authority_lock = (
        _AUTHENTICATED_REPARSE_LOCKS[
            int(source_fingerprint[:16], 16) % _AUTHENTICATED_REPARSE_LOCK_STRIPES
        ]
        if source_fingerprint is not None
        else nullcontext()
    )
    with authority_lock:
        hints = _authenticated_reparse_hints(raw_ast, context) if context is not None else ()
        if context is not None:
            fast_fingerprint, fast_snapshot = _authenticated_reparse_fast_snapshot(raw_ast)
        else:
            fast_fingerprint = _FastGraphFingerprint("", 0, 0, "invalid_structure")
            fast_snapshot = None
        fast_key = (
            _authenticated_reparse_fast_key(
                raw_ast,
                context,
                ir,
                fast_fingerprint=fast_fingerprint,
                source_digest=source_fingerprint,
                source_byte_length=source_byte_length,
                hints=hints,
            )
            if context is not None
            and source_fingerprint is not None
            and source_byte_length is not None
            else None
        )
        fast_lookup_available = (
            fast_key is not None and fast_fingerprint.reason is None and fast_snapshot is not None
        )
        authority_cache_key: object = ("fast", fast_key) if fast_lookup_available else None
        fingerprint: _AuthorityFingerprint | None = None
        if not fast_lookup_available:
            fingerprint = _static_atob_cache_fingerprint(raw_ast)
            authority_cache_key = (
                "full",
                fingerprint.digest,
                fingerprint.work,
                fingerprint.reason,
                fast_key,
            )
        cache_key = (
            id(raw_ast),
            ir.file_hash,
            ir.partial,
            context.file_hash if context is not None else None,
            authority_cache_key,
            _MAX_AUTHENTICATED_REPARSE_SOURCE_BYTES,
            _MAX_AUTHENTICATED_REPARSE_GRAPH_WORK,
            _MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_WORK,
            _MAX_AUTHENTICATED_REPARSE_FAST_FINGERPRINT_BYTES,
            _MAX_STATIC_ATOB_TRACE_WORK,
            _MAX_STATIC_ATOB_DEGRADED_REPLAY_WORK,
            _MAX_STATIC_ATOB_DEGRADED_REPLAY_TOTAL_WORK,
            id(parse_js),
        )
        if context is not None:
            cached = context.__dict__.get("_public_static_analysis_cache")
            if isinstance(cached, tuple) and len(cached) == 2:
                cached_key, analysis = cached
                if cached_key == cache_key and isinstance(analysis, PublicStaticAnalysis):
                    if (
                        not fast_lookup_available
                        or fast_key is None
                        or source is None
                        or source_fingerprint is None
                        or source_byte_length is None
                        or fast_snapshot is None
                        or _authenticated_reparse_fast_inputs_match(
                            raw_ast,
                            context,
                            ir,
                            source=source,
                            expected_fast_key=fast_key,
                            expected_fingerprint=fast_fingerprint,
                            source_digest=source_fingerprint,
                            source_byte_length=source_byte_length,
                        )
                    ):
                        return analysis
                    _clear_authenticated_reparse_cache(context, ir)

        fast_hit = False
        source_binding_reason: str | None
        if context is not None and fast_lookup_available and fast_key is not None:
            assert source is not None
            assert source_fingerprint is not None
            assert source_byte_length is not None
            assert fast_snapshot is not None
            fast_hit, source_binding_reason = _authenticated_reparse_fast_cached_reason(
                context,
                ir,
                fast_key,
            )
            if fast_hit and not _authenticated_reparse_fast_inputs_match(
                raw_ast,
                context,
                ir,
                source=source,
                expected_fast_key=fast_key,
                expected_fingerprint=fast_fingerprint,
                source_digest=source_fingerprint,
                source_byte_length=source_byte_length,
            ):
                _clear_authenticated_reparse_cache(context, ir)
                source_binding_reason = "authenticated_reparse_input_changed"
        if not fast_hit:
            fingerprint = fingerprint or _static_atob_cache_fingerprint(raw_ast)
            if fast_key is None and context is not None:
                source_binding_reason = "authenticated_reparse_input_changed"
            else:
                source_binding_reason = _static_source_binding_reason(
                    raw_ast,
                    context,
                    ir=ir,
                    source=source,
                    fast_key=fast_key,
                    fingerprint=fingerprint,
                    source_digest=source_fingerprint,
                    source_byte_length=source_byte_length,
                )
    if source_binding_reason is not None:
        source_binding_limit = {
            "ast_work_cap": _MAX_STATIC_AUTHORITY_WORK,
            "ast_node_cap": _MAX_STATIC_AST_NODES,
            "authenticated_reparse_source_cap": (_MAX_AUTHENTICATED_REPARSE_SOURCE_BYTES),
            "authenticated_reparse_graph_work_cap": (_MAX_AUTHENTICATED_REPARSE_GRAPH_WORK),
        }.get(source_binding_reason)
        _record_public_incomplete(
            context,
            phase="static_atob_authority",
            reason=source_binding_reason,
            limit=source_binding_limit,
        )
        invalid = _public_static_analysis_without_advanced_facts(
            source_binding_valid=False,
        )
        if context is not None:
            context.__dict__["_public_static_analysis_cache"] = (
                cache_key,
                invalid,
            )
        return invalid

    source_offsets_are_utf16 = (
        authoritative_ast_source_coordinate_space(raw_ast) == "utf16_code_unit"
    )
    authority_reason = _static_full_authority_reason(ir, raw_ast, context)
    if authority_reason is not None:
        _record_public_incomplete(
            context,
            phase="static_atob_authority",
            reason=authority_reason,
            limit=None,
        )
        degraded = _public_static_analysis_without_advanced_facts(
            source_binding_valid=True,
            source_offsets_are_utf16=source_offsets_are_utf16,
        )
        if context is not None:
            context.__dict__["_public_static_analysis_cache"] = (
                cache_key,
                degraded,
            )
        return degraded

    analyzer = _StaticStringAnalyzer(raw_ast, context, ir.file_hash) if raw_ast else None
    if analyzer is None:
        candidates: tuple[StaticStringCandidate, ...] = ()
        atob_candidates: tuple[StaticAtobCandidate, ...] = ()
    else:
        candidates, atob_candidates = analyzer.analyze()
        if _static_analyzer_incomplete(analyzer):
            degraded = _public_static_analysis_without_advanced_facts(
                source_binding_valid=True,
                source_offsets_are_utf16=source_offsets_are_utf16,
                degraded_atob_candidates=analyzer.degraded_atob_candidates,
            )
            if context is not None:
                context.__dict__["_public_static_analysis_cache"] = (
                    cache_key,
                    degraded,
                )
            return degraded
    exact_ranges: list[tuple[int, int]] = []
    suppressed_keys: set[_LiteralKey] = set()
    composed_direct_keys: set[_LiteralKey] = set()
    contextual: list[tuple[_LiteralKey, tuple[PublicConfigurationMatch, ...]]] = []
    literal_ranges: dict[_LiteralKey, tuple[int, int]] = {
        next(iter(candidate.literal_keys)): (candidate.source_start, candidate.source_end)
        for candidate in candidates
        if not candidate.composed
        and len(candidate.literal_keys) == 1
        and candidate.source_start < candidate.source_end
    }

    for candidate in candidates:
        matches = iter_public_configuration_matches(
            candidate.value,
            allow_legacy_storage=_allows_legacy_storage(candidate),
            context=context,
        )
        if not candidate.composed and _allows_legacy_storage(candidate) and matches:
            for key in candidate.literal_keys:
                contextual.append((key, matches))
        if not candidate.composed:
            continue
        composed_direct_keys.update(candidate.direct_literal_keys)
        if matches and not public_configuration_residuals(candidate.value, matches):
            if candidate.source_start < candidate.source_end:
                exact_ranges.append((candidate.source_start, candidate.source_end))
            exact_ranges.extend(
                literal_ranges[key] for key in candidate.literal_keys if key in literal_ranges
            )
            suppressed_keys.update(candidate.literal_keys)

    analysis = PublicStaticAnalysis(
        source_binding_valid=True,
        authority_valid=True,
        candidates=tuple(candidates),
        atob_candidates=tuple(atob_candidates),
        _degraded_atob_candidates=(),
        blocked_atob_expression_ranges=(
            tuple(sorted(analyzer.blocked_atob_expression_ranges)) if analyzer is not None else ()
        ),
        _uncertain_atob_expression_ranges=(),
        _no_normal_completion_expression_ranges=(
            tuple(sorted(analyzer.no_normal_completion_expression_ranges))
            if analyzer is not None
            else ()
        ),
        _no_normal_completion_barriers=(
            tuple(
                sorted(
                    analyzer.no_normal_completion_barriers,
                    key=lambda barrier: (
                        barrier.expression_range,
                        barrier.phase,
                        barrier.argument_index if barrier.argument_index is not None else -1,
                        barrier.barrier_range or (-1, -1),
                    ),
                )
            )
            if analyzer is not None
            else ()
        ),
        exact_public_expression_ranges=tuple(sorted(set(exact_ranges))),
        suppressed_literal_keys=frozenset(suppressed_keys),
        composed_direct_literal_keys=frozenset(composed_direct_keys),
        eval_source_literal_keys=frozenset(analyzer.eval_source_literal_keys)
        if analyzer is not None
        else frozenset(),
        contextual_literal_matches=tuple(contextual),
        source_offsets_are_utf16=(
            analyzer.source_offsets_are_utf16 if analyzer is not None else False
        ),
    )
    if context is not None:
        context.__dict__["_public_static_analysis_cache"] = (cache_key, analysis)
    return analysis


def _source_bound_ir_signatures(
    ir: IntermediateRepresentation,
) -> _SourceBoundIRSignatures:
    work = 0
    capped = False

    def digest(payload: dict[str, Any]) -> str | None:
        nonlocal work, capped
        remaining = _MAX_SOURCE_BOUND_IR_WORK - work
        if remaining <= 0:
            capped = True
            return None
        result = canonical_ast_structural_digest(
            payload,
            max_work=remaining,
        )
        work += result.work
        if result.reason == "work_cap":
            capped = True
        return result.sha256 if result.reason is None else None

    literal_signatures = tuple(
        digest(
            {
                "type": "IRStringLiteral",
                "value": literal.value,
                "raw": literal.raw,
                "line": literal.line,
                "column": literal.column,
                "end_line": literal.end_line,
                "end_column": literal.end_column,
                "context": literal.context,
                "source_start": literal.source_start,
                "source_end": literal.source_end,
                "source_coordinate_space": literal.source_coordinate_space,
                "source_file_hash": literal.source_file_hash,
                "decoded_source_provenance_version": (literal.decoded_source_provenance_version),
                "decoded_source_spans": [
                    span.model_dump(mode="json") for span in literal.decoded_source_spans
                ],
            }
        )
        for literal in ir.string_literals
    )
    call_signatures: list[str | None] = []
    for call in ir.function_calls:
        arguments_digest = digest(
            {
                "type": "IRFunctionCallArguments",
                "arguments": call.arguments,
            }
        )
        call_signatures.append(
            digest(
                {
                    "type": "IRFunctionCall",
                    "name": call.name,
                    "full_name": call.full_name,
                    "scope": call.scope,
                    "line": call.line,
                    "column": call.column,
                    "arguments_sha256": arguments_digest,
                }
            )
            if arguments_digest is not None
            else None
        )
    identifier_signatures = tuple(
        (
            name,
            digest(
                {
                    "type": "IRIdentifier",
                    "map_name": name,
                    "name": identifier.name,
                    "scope": identifier.scope,
                    "line": identifier.line,
                    "column": identifier.column,
                }
            ),
        )
        for name, identifiers in ir.identifiers.items()
        for identifier in identifiers
    )
    import_signatures = tuple(
        digest(
            {
                "type": "IRImportDeclaration",
                "source": declaration.source,
                "specifiers": declaration.specifiers,
                "is_dynamic": declaration.is_dynamic,
                "line": declaration.line,
            }
        )
        for declaration in ir.imports
    )
    fingerprint = (
        None
        if capped
        else digest(
            {
                "type": "SourceBoundIRRelevantFields",
                "has_string_extraction": bool(ir.string_literals),
                "has_call_extraction": bool(ir.function_calls),
                "has_import_extraction": bool(ir.imports),
                "partial": ir.partial,
                "string_literals": [
                    signature if signature is not None else f"invalid:{index}"
                    for index, signature in enumerate(literal_signatures)
                ],
                "function_calls": [
                    signature if signature is not None else f"invalid:{index}"
                    for index, signature in enumerate(call_signatures)
                ],
                "identifiers": [
                    [
                        name,
                        signature if signature is not None else f"invalid:{index}",
                    ]
                    for index, (name, signature) in enumerate(identifier_signatures)
                ],
                "imports": [
                    signature if signature is not None else f"invalid:{index}"
                    for index, signature in enumerate(import_signatures)
                ],
            }
        )
    )
    return _SourceBoundIRSignatures(
        literal_signatures,
        tuple(call_signatures),
        identifier_signatures,
        import_signatures,
        fingerprint,
        work,
        "work_cap" if capped else None,
    )


def _empty_source_bound_ir_view() -> SourceBoundIRView:
    return SourceBoundIRView(
        direct_string_literals=(),
        function_calls=(),
        identifiers=MappingProxyType({}),
        imports=(),
        partial=True,
    )


def source_bound_ir_view(
    ir: IntermediateRepresentation,
    context: AnalysisContext,
    *,
    analysis: PublicStaticAnalysis | None = None,
) -> SourceBoundIRView | None:
    """Return an exact original/rebuilt IR intersection after source binding succeeds."""

    analysis = public_static_analysis(ir, context)
    raw_ast = ir.raw_ast
    if not analysis.source_binding_valid or not isinstance(raw_ast, dict):
        return None
    original_signatures = _source_bound_ir_signatures(ir)
    if original_signatures.fingerprint is None:
        if original_signatures.reason == "work_cap":
            _record_public_incomplete(
                context,
                phase="source_bound_ir_validation",
                reason="source_bound_ir_work_cap",
                limit=_MAX_SOURCE_BOUND_IR_WORK,
                work=original_signatures.work,
            )
        return _empty_source_bound_ir_view()
    cached = context.__dict__.get("_source_bound_ir_view_cache")
    if (
        isinstance(cached, tuple)
        and len(cached) == 7
        and cached[0] == id(ir)
        and cached[1] == id(raw_ast)
        and cached[2] == ir.file_url
        and cached[3] == ir.file_hash
        and cached[4] is analysis
        and cached[5] == original_signatures.fingerprint
        and isinstance(cached[6], SourceBoundIRView)
    ):
        return cached[6]

    rebuilt = build_ir(
        raw_ast,
        ir.file_url,
        ir.file_hash,
        extract_strings=bool(ir.string_literals),
        extract_calls=bool(ir.function_calls),
        extract_imports=bool(ir.imports),
        build_call_graph=False,
    )
    rebuilt_signatures = _source_bound_ir_signatures(rebuilt)
    if rebuilt_signatures.fingerprint is None:
        if rebuilt_signatures.reason == "work_cap":
            _record_public_incomplete(
                context,
                phase="source_bound_ir_validation",
                reason="source_bound_ir_work_cap",
                limit=_MAX_SOURCE_BOUND_IR_WORK,
                work=rebuilt_signatures.work,
            )
        return _empty_source_bound_ir_view()
    original_literal_signatures = {
        signature for signature in original_signatures.string_literals if signature is not None
    }
    rebuilt_literals = tuple(
        literal
        for literal, signature in zip(
            rebuilt.string_literals,
            rebuilt_signatures.string_literals,
            strict=True,
        )
        if signature is not None and signature in original_literal_signatures
    )
    original_call_signatures = {
        signature for signature in original_signatures.function_calls if signature is not None
    }
    rebuilt_calls = tuple(
        call
        for call, signature in zip(
            rebuilt.function_calls,
            rebuilt_signatures.function_calls,
            strict=True,
        )
        if signature is not None and signature in original_call_signatures
    )
    original_identifier_signatures = {
        item for item in original_signatures.identifiers if item[1] is not None
    }
    rebuilt_identifiers: dict[str, list[Identifier]] = {}
    identifier_index = 0
    for name, identifiers in rebuilt.identifiers.items():
        for identifier in identifiers:
            signature_item = rebuilt_signatures.identifiers[identifier_index]
            identifier_index += 1
            if signature_item in original_identifier_signatures:
                rebuilt_identifiers.setdefault(name, []).append(identifier)
    original_import_signatures = {
        signature for signature in original_signatures.imports if signature is not None
    }
    rebuilt_imports = tuple(
        declaration
        for declaration, signature in zip(
            rebuilt.imports,
            rebuilt_signatures.imports,
            strict=True,
        )
        if signature is not None and signature in original_import_signatures
    )
    direct_keys: set[tuple[int, int, str, int, int]] = set()
    pending: list[Any] = [raw_ast]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if not isinstance(current, dict):
            continue
        identity = id(current)
        if identity in seen:
            continue
        seen.add(identity)
        node_type = current.get("type")
        direct_value = current.get("value")
        if node_type == "TemplateElement" and isinstance(direct_value, dict):
            direct_value = direct_value.get("cooked")
        if (
            node_type in {"Literal", "StringLiteral", "TemplateElement"}
            and current.get("synthetic") is not True
            and isinstance(direct_value, str)
        ):
            start = current.get("loc", {}).get("start", {})
            node_range = current.get("range")
            if (
                isinstance(start, dict)
                and type(start.get("line")) is int
                and type(start.get("column")) is int
                and isinstance(node_range, list)
                and len(node_range) == 2
                and type(node_range[0]) is int
                and type(node_range[1]) is int
            ):
                direct_keys.add(
                    (
                        start["line"],
                        start["column"],
                        direct_value,
                        node_range[0],
                        node_range[1],
                    )
                )
        for key, value in current.items():
            if key in {
                "loc",
                "range",
                "raw",
                AST_SOURCE_COORDINATE_METADATA_KEY,
                AST_SOURCE_SHA256_METADATA_KEY,
                AST_STRUCTURAL_SHA256_METADATA_KEY,
            }:
                continue
            if isinstance(value, dict):
                pending.append(value)
            elif isinstance(value, list):
                pending.extend(item for item in value if isinstance(item, dict))

    direct_literals = tuple(
        literal
        for literal in rebuilt_literals
        if literal.source_start is not None
        and literal.source_end is not None
        and (
            literal.line,
            literal.column,
            literal.value,
            literal.source_start,
            literal.source_end,
        )
        in direct_keys
    )
    view = SourceBoundIRView(
        direct_string_literals=direct_literals,
        function_calls=rebuilt_calls,
        identifiers=MappingProxyType(
            {name: tuple(identifiers) for name, identifiers in rebuilt_identifiers.items()}
        ),
        imports=rebuilt_imports,
        partial=rebuilt.partial,
    )
    context.__dict__["_source_bound_ir_view_cache"] = (
        id(ir),
        id(raw_ast),
        ir.file_url,
        ir.file_hash,
        analysis,
        original_signatures.fingerprint,
        view,
    )
    return view


def _static_atob_values_from_analysis(
    analysis: PublicStaticAnalysis,
    *,
    include_degraded: bool = False,
) -> Mapping[tuple[int, int], str]:
    """Project a detector's already-authenticated local analysis."""
    values_by_range: dict[tuple[int, int], set[str]] = {}
    blocked_ranges = frozenset(analysis.blocked_atob_expression_ranges)
    for candidate in analysis.atob_candidates:
        if not candidate.result_expression_ranges:
            continue
        ranges = {
            candidate.expression_range,
            *candidate.result_expression_ranges,
        }
        if candidate.expression_range in blocked_ranges and any(
            result_range != candidate.expression_range
            for result_range in candidate.result_expression_ranges
        ):
            # The body range belongs to accepted and blocked invocation frames. The exact outer
            # range remains authoritative without letting a later frame reuse its decoded value.
            ranges.discard(candidate.expression_range)
        for expression_range in sorted(ranges):
            values_by_range.setdefault(expression_range, set()).add(candidate.decoded_value)
    if include_degraded:
        for candidate in analysis._degraded_atob_candidates:
            for expression_range in set(candidate.result_expression_ranges):
                values_by_range.setdefault(expression_range, set()).add(candidate.decoded_value)
    return MappingProxyType(
        {
            expression_range: next(iter(values))
            for expression_range, values in values_by_range.items()
            if len(values) == 1
        }
    )


def static_atob_values(
    ir: IntermediateRepresentation,
    context: AnalysisContext | None = None,
) -> Mapping[tuple[int, int], str]:
    """Return an ephemeral, read-only map of proven atob-call ranges to decoded values."""
    return _static_atob_values_from_analysis(public_static_analysis(ir, context))


def decoded_source_provenance_payload(
    *,
    source_spans: tuple[DecodedSourceSpan, ...] | None,
    value_start: int,
    value_end: int,
    file_hash: str | None,
) -> dict[str, object] | None:
    """Build a hash-bound, match-sliced projection from verified ordered spans."""

    if source_spans is None or not file_hash or value_start < 0 or value_end <= value_start:
        return None
    projected = slice_decoded_source_spans(source_spans, value_start, value_end)
    if len(projected) > _MAX_DECODED_PROVENANCE_OUTPUT_SPANS:
        return None
    cursor = value_start
    for span in projected:
        if span.value_start != cursor:
            return None
        cursor = span.value_end
    if cursor != value_end:
        return None
    return {
        "version": JS_STRING_CODEC_VERSION,
        "coordinate_space": "unicode_code_point",
        "file_hash": file_hash,
        "value_start": value_start,
        "value_end": value_end,
        "source_spans": [span.model_dump(mode="json") for span in projected],
    }


def _service_account_properties(
    raw_ast: dict[str, Any],
    context: AnalysisContext,
) -> Iterator[tuple[int, int]]:
    stack: list[Any] = [raw_ast]
    visited = 0
    while stack:
        current = stack.pop()
        if not isinstance(current, dict):
            continue
        visited += 1
        if visited > _MAX_STATIC_AST_NODES:
            _record_public_incomplete(
                context,
                phase="service_account_detection",
                reason="service_account_ast_node_cap",
                limit=_MAX_STATIC_AST_NODES,
            )
            return
        if current.get("type") == "Property" and _static_property_name(current) == "type":
            value = current.get("value")
            if (
                isinstance(value, dict)
                and value.get("type") == "Literal"
                and value.get("value") == "service_account"
            ):
                start = value.get("loc", {}).get("start", {})
                line = start.get("line")
                column = start.get("column")
                if isinstance(line, int) and isinstance(column, int):
                    yield line, column
        for key, value in current.items():
            if key in {"loc", "range", "raw"}:
                continue
            if isinstance(value, dict):
                stack.append(value)
            elif isinstance(value, list):
                stack.extend(item for item in value if isinstance(item, dict))


class PublicConfigDetector(BaseRule):
    """Surface client configuration without treating it as an authenticator."""

    id = "public-config-detector"
    name = "Public Client Configuration Detector"
    description = "Detects client-visible provider identifiers and public configuration"
    category = Category.CONFIG
    severity = Severity.INFO

    def match(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        analysis = public_static_analysis(ir, context)
        if not analysis.source_binding_valid:
            return
        source_view = source_bound_ir_view(ir, context, analysis=analysis)
        if source_view is None:
            return
        seen: set[tuple[str, int, int]] = set()
        represented_literal_keys: set[_LiteralKey] = set()

        for candidate in analysis.candidates:
            represented_literal_keys.update(candidate.literal_keys)
            if (
                not candidate.composed
                and candidate.literal_keys & analysis.composed_direct_literal_keys
            ):
                continue
            matches = iter_public_configuration_matches(
                candidate.value,
                allow_legacy_storage=_allows_legacy_storage(candidate),
                context=context,
            )
            for match in matches:
                match_column = (
                    len(candidate.value[: match.start].encode("utf-16-le")) // 2
                    if analysis.source_offsets_are_utf16
                    else match.start
                )
                column = candidate.column if candidate.composed else candidate.column + match_column
                key = (match.value_type, candidate.line, column)
                if key in seen:
                    continue
                seen.add(key)
                provenance: dict[str, object] = {
                    "static_composed": candidate.composed,
                    "source_start": candidate.source_start,
                    "source_end": candidate.source_end,
                    "resolved_match_start": match.start,
                    "resolved_match_end": match.end,
                }
                decoded_provenance = decoded_source_provenance_payload(
                    source_spans=candidate.decoded_source_spans,
                    value_start=match.start,
                    value_end=match.end,
                    file_hash=(
                        candidate.source_file_hash
                        if candidate.source_file_hash == ir.file_hash
                        else None
                    ),
                )
                if decoded_provenance is not None:
                    provenance["decoded_source_provenance"] = decoded_provenance
                yield self._result(
                    value_type=match.value_type,
                    label=match.label,
                    value=match.value,
                    line=candidate.line,
                    column=column,
                    ast_node_type=candidate.ast_node_type,
                    provenance=provenance,
                )

        # Preserve literal coverage when AST resolution was capped or a dynamic template cannot be
        # folded. Resolved composed fragments are intentionally owned by their maximal expression.
        for literal in source_view.direct_string_literals:
            literal_key = (literal.line, literal.column, literal.value or "")
            if literal_key in represented_literal_keys:
                continue
            for match in iter_public_configuration_matches(
                literal.value or "",
                context=context,
            ):
                match_column = (
                    len((literal.value or "")[: match.start].encode("utf-16-le")) // 2
                    if analysis.source_offsets_are_utf16
                    else match.start
                )
                key = (match.value_type, literal.line, literal.column + match_column)
                if key in seen:
                    continue
                seen.add(key)
                yield self._result(
                    value_type=match.value_type,
                    label=match.label,
                    value=match.value,
                    line=literal.line,
                    column=literal.column + match_column,
                )

        if not analysis.authority_valid:
            return
        for line, column in _service_account_properties(ir.raw_ast or {}, context):
            key = ("google_service_account", line, column)
            if key in seen:
                continue
            seen.add(key)
            yield self._result(
                value_type="google_service_account",
                label="Google service-account document marker",
                value="service_account",
                line=line,
                column=column,
                ast_node_type="Property",
                guidance=(
                    "Inspect the same document for a private_key or other credential fields; "
                    "the type marker alone is not a secret."
                ),
            )

    def _result(
        self,
        *,
        value_type: str,
        label: str,
        value: str,
        line: int,
        column: int,
        ast_node_type: str = "Literal",
        guidance: str | None = None,
        provenance: dict[str, object] | None = None,
    ) -> RuleResult:
        review_guidance = guidance or (
            "Verify the expected project/account, provider restrictions, allowed origins, and abuse "
            "controls. Do not rotate based on this public identifier alone."
        )
        metadata: dict[str, object] = {
            "sensitivity": "public_identifier",
            "public_identifier": True,
            "credential_capability": False,
            "intended_client_visible": True,
            "review_guidance": review_guidance,
        }
        if provenance:
            metadata["static_string_provenance"] = provenance
        return RuleResult(
            rule_id=self.id,
            category=self.category,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            title=f"Client Configuration: {label}",
            description=(
                f"Found {label} in client code. This is not an authenticator by itself; "
                f"{review_guidance}"
            ),
            extracted_value=value,
            value_type=value_type,
            line=line,
            column=column,
            ast_node_type=ast_node_type,
            tags=["public-config", "client-visible", value_type],
            metadata=metadata,
        )
