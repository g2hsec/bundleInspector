"""
Secret detector.

Detects hardcoded secrets, API keys, tokens, and credentials.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import warnings
from bisect import bisect_left, bisect_right
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, TypedDict

from bundleInspector.reporter.redaction import credential_slot_for_name
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.detectors.flags import match_feature_flag_key
from bundleInspector.rules.detectors.public_config import (
    PublicConfigurationMatch,
    PublicStaticAnalysis,
    SourceBoundIRView,
    StaticAtobCandidate,
    decoded_source_provenance_payload,
    iter_public_configuration_matches,
    public_static_analysis,
    qualified_static_atob_projections,
    residuals_after_spans,
    source_bound_ir_view,
)
from bundleInspector.rules.eval_consumption import register_eval_secret_result
from bundleInspector.rules.eval_projection import EvalAtobProjectionV1
from bundleInspector.rules.semantic_evidence import SafeStringRole, collect_safe_string_roles
from bundleInspector.storage.models import (
    Category,
    Confidence,
    DecodedSourceSpan,
    IntermediateRepresentation,
    Severity,
    StringLiteral,
)


def _extract_required_prefix(pattern: str) -> str | None:
    """
    Return a leading literal substring that MUST appear in any match of `pattern`,
    or None if one cannot be soundly determined.

    Used as a cheap, exact pre-filter for the secret-pattern loop: if the required
    literal is absent from a candidate string, the pattern cannot possibly match, so
    it is skipped. Only a contiguous run of leading top-level LITERAL characters is
    collected, after skipping leading zero-width assertions (`^`, `\\b`, lookarounds).
    Quantified/optional/class/alternation constructs stop collection, so the prefix is
    always mandatory (never optional) and skipping on its absence never drops a match.
    Any parsing difficulty yields None (the pattern then always runs).
    """
    try:
        parser = re.__dict__.get("_parser")
        if parser is None:
            return None
        parsed = parser.parse(pattern)
    except Exception:
        return None
    chars: list[str] = []
    started = False
    for op, av in parsed:
        name = getattr(op, "name", str(op))
        if name == "LITERAL":
            try:
                chars.append(chr(av))
            except (ValueError, TypeError):
                break
            started = True
        elif name in ("AT", "ASSERT", "ASSERT_NOT") and not started:
            continue  # leading zero-width assertion: following literals stay mandatory
        else:
            break
    return "".join(chars) if chars else None


def _provider_prefix_table(
    compiled: list[tuple[re.Pattern[str], str, Severity, str | None]],
) -> dict[str, tuple[str, ...]]:
    """Map each provider type to its mandatory literal prefixes, longest first."""
    prefixes: dict[str, set[str]] = {}
    for _pattern, value_type, _severity, required in compiled:
        bucket = prefixes.setdefault(value_type, set())
        if required is not None:
            bucket.add(required)
    return {
        value_type: tuple(sorted(bucket, key=lambda prefix: (-len(prefix), prefix)))
        for value_type, bucket in prefixes.items()
    }


class _SessionOverride(TypedDict):
    value_type: str
    severity: Severity
    confidence: Confidence


@dataclass(frozen=True)
class _ProviderCandidate:
    start: int
    end: int
    value: str
    matched_text: str
    value_type: str
    severity: Severity
    uses_capture_group: bool


@dataclass(frozen=True)
class _SecretStringCandidate:
    value: str
    line: int
    column: int
    ast_node_type: str
    composed: bool
    public_matches: tuple[PublicConfigurationMatch, ...]
    source_start: int | None
    source_end: int | None
    decoded_source_spans: tuple[DecodedSourceSpan, ...] | None
    source_file_hash: str | None
    literal_keys: frozenset[tuple[int, int, str]]
    property_name: str | None = None
    has_exact_credential_slot: bool = False
    analysis_value: str | None = field(default=None, repr=False)
    static_transform: str | None = None
    eval_projection: EvalAtobProjectionV1 | None = field(default=None, repr=False, compare=False)


_ASTRAL_CHARACTER = re.compile("[\U00010000-\U0010ffff]")
_BASE64_ALPHABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)
_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class _SourceCoordinates:
    """Map Python string indices to parser source offsets (code points or UTF-16 code units)."""

    __slots__ = ("_astral_ends", "_astral_positions", "_length", "_utf16")

    def __init__(self, source: str, *, utf16: bool) -> None:
        positions = [match.start() for match in _ASTRAL_CHARACTER.finditer(source)] if utf16 else []
        self._utf16 = utf16
        self._astral_positions = positions
        # Exclusive UTF-16 end offset of every astral character, in source order.
        self._astral_ends = [position + index + 2 for index, position in enumerate(positions)]
        self._length = len(source)

    def to_offset(self, index: int) -> int:
        return index + bisect_left(self._astral_positions, index)

    def to_index(self, offset: int) -> int | None:
        index = offset - bisect_right(self._astral_ends, offset)
        if not (0 <= index <= self._length) or self.to_offset(index) != offset:
            return None
        return index

    def length(self, text: str) -> int:
        if not self._utf16:
            return len(text)
        return len(text) + len(_ASTRAL_CHARACTER.findall(text))


@dataclass(frozen=True, slots=True)
class _LiteralSpan:
    start: int
    end: int
    body_start: int
    body_end: int
    template: bool


class _LiteralSpanIndex:
    """Disjoint parser string-literal spans with exact start lookup and body containment."""

    __slots__ = ("_by_start", "_spans", "_starts")

    def __init__(self, spans: list[_LiteralSpan]) -> None:
        self._spans = spans
        self._starts = [span.start for span in spans]
        self._by_start = {span.start: span for span in spans}

    @classmethod
    def build(
        cls,
        literals: tuple[StringLiteral, ...] | list[StringLiteral],
        *,
        coordinates: _SourceCoordinates,
    ) -> _LiteralSpanIndex | None:
        by_start: dict[int, _LiteralSpan] = {}
        for literal in literals:
            start, end = literal.source_start, literal.source_end
            if type(start) is not int or type(end) is not int or end <= start:
                continue
            if literal.context == "TemplateLiteral":
                body_start = start + 1
                body_end = min(end, body_start + coordinates.length(literal.raw or ""))
                template = True
            else:
                body_start, body_end, template = start + 1, max(start + 1, end - 1), False
            by_start.setdefault(start, _LiteralSpan(start, end, body_start, body_end, template))
        if not by_start:
            return None
        return cls(sorted(by_start.values(), key=lambda span: span.start))

    def starting_at(self, offset: int) -> _LiteralSpan | None:
        return self._by_start.get(offset)

    def body_containing(self, offset: int) -> _LiteralSpan | None:
        index = bisect_right(self._starts, offset) - 1
        if index < 0:
            return None
        span = self._spans[index]
        return span if span.body_start <= offset < span.body_end else None


@dataclass(frozen=True, slots=True)
class _AwsSecretSlot:
    slot_name: str
    paired: bool


@dataclass(frozen=True)
class _SecretAstFacts:
    """Bounded AST facts used only to *type* or *admit* candidates the detector already sees."""

    aws_secret_slots: dict[tuple[int, int, str], _AwsSecretSlot]
    buffer_calls: tuple[tuple[str, str, int, int, int, int], ...]
    # Decoder globals with in-file shadowing/replacement evidence (P2: never assumed).
    rebound_globals: frozenset[str]
    complete: bool
    # (line, column, node type) of each static alternative of a slot value behind ``||`` / ``??``
    # / ``?:`` -> (slot name, operator) (R3-07).
    slot_alternatives: dict[tuple[int, int, str], tuple[str, str]] = field(default_factory=dict)


class SecretDetector(BaseRule):
    """
    Detect hardcoded secrets in JavaScript.

    Uses multiple detection strategies:
    1. Pattern matching for known secret formats
    2. Entropy analysis for random-looking strings
    3. Context analysis for variable names
    """

    id = "secret-detector"
    name = "Secret Detector"
    description = "Detects hardcoded secrets, API keys, and credentials"
    category = Category.SECRET
    severity = Severity.HIGH
    _SAFE_ROLE_COUNTER_KEYS = {
        SafeStringRole.HTTP_TARGET_PATH: "safe_http_target_path",
        SafeStringRole.QUERY_PARAMETER_NAME: "safe_query_parameter_name",
        SafeStringRole.ENUM_OR_STATUS_VALUE: "safe_enum_or_status_value",
        SafeStringRole.CRYPTO_ALPHABET: "safe_crypto_alphabet",
        SafeStringRole.BABEL_INSTANCE_FIELD_NAME: "safe_babel_field_name",
    }
    _MAX_PROVIDER_CANDIDATES = 4096
    _MAX_RESIDUAL_CANDIDATES = 4096
    _MAX_QUERY_FIELD_CANDIDATES = 4096
    _MAX_QUERY_NAME_CHARACTERS = 512
    _MAX_QUERY_SCAN_CHARACTERS = 16_384
    _MAX_CREDENTIAL_SLOT_WORK = 50_000

    # Known secret patterns with (pattern, type, severity)
    SECRET_PATTERNS = [
        # ===========================================
        # Cloud Providers
        # ===========================================
        # AWS
        (r"AKIA[0-9A-Z]{16}", "aws_access_key", Severity.CRITICAL),
        (r"ABIA[0-9A-Z]{16}", "aws_access_key", Severity.CRITICAL),
        (r"ACCA[0-9A-Z]{16}", "aws_access_key", Severity.CRITICAL),
        (r"ASIA[0-9A-Z]{16}", "aws_temp_access_key", Severity.CRITICAL),
        (
            r"(?:aws|amazon).{0,20}secret.{0,20}['\"]([0-9a-zA-Z/+]{40})['\"]",
            "aws_secret_key",
            Severity.CRITICAL,
        ),
        # Azure
        (
            r"(?:AccountKey|account_key|storage_key|storageKey)\s*[=:]\s*['\"]?([a-zA-Z0-9+/]{86}==)",
            "azure_storage_key",
            Severity.HIGH,
        ),
        (
            r"DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[^;]+",
            "azure_connection_string",
            Severity.CRITICAL,
        ),
        # Google Cloud
        (r"AIza[0-9A-Za-z_-]{35}", "google_api_key", Severity.HIGH),
        (r"ya29\.[0-9A-Za-z_-]+", "google_oauth_token", Severity.HIGH),
        # DigitalOcean
        (r"dop_v1_[a-f0-9]{64}", "digitalocean_pat", Severity.HIGH),
        (r"doo_v1_[a-f0-9]{64}", "digitalocean_oauth", Severity.HIGH),
        (r"dor_v1_[a-f0-9]{64}", "digitalocean_refresh", Severity.HIGH),
        # ===========================================
        # AI/ML Services
        # ===========================================
        # OpenAI
        (r"sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20}", "openai_api_key", Severity.CRITICAL),
        (r"sk-proj-[a-zA-Z0-9_-]{48,}", "openai_project_key", Severity.CRITICAL),
        (r"sk-[a-zA-Z0-9]{48,}", "openai_api_key", Severity.CRITICAL),
        # Anthropic (Claude)
        (r"sk-ant-api[0-9]{2}-[a-zA-Z0-9_-]{93}", "anthropic_api_key", Severity.CRITICAL),
        # Hugging Face
        (r"hf_[a-zA-Z0-9]{34}", "huggingface_token", Severity.HIGH),
        # Replicate
        (r"r8_[a-zA-Z0-9]{40}", "replicate_api_key", Severity.HIGH),
        # ===========================================
        # Version Control & CI/CD
        # ===========================================
        # GitHub
        (r"ghp_[0-9a-zA-Z]{36}", "github_pat", Severity.CRITICAL),
        (r"gho_[0-9a-zA-Z]{36}", "github_oauth", Severity.CRITICAL),
        (r"ghu_[0-9a-zA-Z]{36}", "github_user_token", Severity.HIGH),
        (r"ghs_[0-9a-zA-Z]{36}", "github_server_token", Severity.HIGH),
        (r"ghr_[0-9a-zA-Z]{36}", "github_refresh_token", Severity.HIGH),
        (
            r"github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}",
            "github_fine_grained_pat",
            Severity.CRITICAL,
        ),
        # GitLab
        (r"glpat-[0-9a-zA-Z_-]{20}", "gitlab_pat", Severity.CRITICAL),
        (r"glptt-[0-9a-f]{40}", "gitlab_pipeline_token", Severity.HIGH),
        (r"GR1348941[0-9a-zA-Z_-]{20}", "gitlab_runner_token", Severity.HIGH),
        # Bitbucket
        (r"ATBB[a-zA-Z0-9]{32}", "bitbucket_app_password", Severity.HIGH),
        # NPM
        (r"npm_[a-zA-Z0-9]{36}", "npm_access_token", Severity.HIGH),
        # PyPI
        (r"pypi-AgEIcHlwaS5vcmc[a-zA-Z0-9_-]{50,}", "pypi_api_token", Severity.HIGH),
        # Vercel
        (r"vercel_[a-zA-Z0-9]{24,}", "vercel_token", Severity.HIGH),
        # CircleCI
        (r"circle-token\s*[:=]\s*['\"]?([a-f0-9]{40})['\"]?", "circleci_token", Severity.HIGH),
        # Travis CI
        (r"travis\s*[:=]\s*['\"]?([a-zA-Z0-9]{22})['\"]?", "travis_token", Severity.HIGH),
        # ===========================================
        # Payment Providers
        # ===========================================
        # Stripe
        (r"sk_live_[0-9a-zA-Z]{24,}", "stripe_secret_key", Severity.CRITICAL),
        (r"sk_test_[0-9a-zA-Z]{24,}", "stripe_test_key", Severity.MEDIUM),
        (r"rk_live_[0-9a-zA-Z]{24,}", "stripe_restricted_key", Severity.HIGH),
        (r"whsec_[a-zA-Z0-9]{32,}", "stripe_webhook_secret", Severity.HIGH),
        # Square
        (r"sq0atp-[0-9A-Za-z_-]{22}", "square_access_token", Severity.CRITICAL),
        (r"sq0csp-[0-9A-Za-z_-]{43}", "square_oauth_secret", Severity.CRITICAL),
        (r"EAAAE[a-zA-Z0-9]{59}", "square_sandbox_token", Severity.MEDIUM),
        # PayPal
        (
            r"access_token\$production\$[a-z0-9]{13}\$[a-f0-9]{32}",
            "paypal_access_token",
            Severity.CRITICAL,
        ),
        (r"A21AA[a-zA-Z0-9_-]{60,}", "paypal_client_secret", Severity.HIGH),
        # Shopify
        (r"shpat_[a-fA-F0-9]{32}", "shopify_access_token", Severity.HIGH),
        (r"shpca_[a-fA-F0-9]{32}", "shopify_custom_app_token", Severity.HIGH),
        (r"shppa_[a-fA-F0-9]{32}", "shopify_private_app_token", Severity.HIGH),
        (r"shpss_[a-fA-F0-9]{32}", "shopify_shared_secret", Severity.HIGH),
        # ===========================================
        # Communication Services
        # ===========================================
        # Twilio
        # Slack
        (r"xox[baprs]-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{24}", "slack_token", Severity.HIGH),
        (r"xox[baprs]-[0-9]{10,}-[a-zA-Z0-9]{24,}", "slack_token", Severity.HIGH),
        (
            r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+",
            "slack_webhook",
            Severity.HIGH,
        ),
        # Discord
        (r"[MN][A-Za-z\d]{23,40}\.[\w-]{6}\.[\w-]{27}", "discord_bot_token", Severity.CRITICAL),
        (
            r"https://discord(?:app)?\.com/api/webhooks/[0-9]+/[a-zA-Z0-9_-]+",
            "discord_webhook",
            Severity.HIGH,
        ),
        # Telegram
        (r"[0-9]{1,32}:AA[0-9A-Za-z_-]{33}", "telegram_bot_token", Severity.HIGH),
        # SendGrid
        (r"SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}", "sendgrid_api_key", Severity.HIGH),
        # Mailgun
        (
            r"(?<![0-9A-Za-z_-])key-[0-9a-zA-Z]{32}(?![0-9A-Za-z_-])",
            "mailgun_api_key",
            Severity.HIGH,
        ),
        (
            r"(?<![0-9a-f])[a-f0-9]{32}-[a-f0-9]{8}-[a-f0-9]{8}(?![0-9a-f-])",
            "mailgun_private_key",
            Severity.HIGH,
        ),
        # Mailchimp
        (r"[a-f0-9]{32}-us[0-9]{1,2}", "mailchimp_api_key", Severity.HIGH),
        # ===========================================
        # Database & Backend Services
        # ===========================================
        # Firebase
        (r"AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}", "firebase_cloud_messaging", Severity.HIGH),
        # Supabase
        (r"sbp_[a-f0-9]{40}", "supabase_service_key", Severity.CRITICAL),
        # Note: the generic HS256 JWT header (eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9) is not
        # Supabase-specific; generic JWTs are caught by the jwt_token pattern below.
        # MongoDB
        (
            r"mongodb\+srv://[^:]{1,256}:[^@]{1,256}@[^/]{1,512}",
            "mongodb_connection_string",
            Severity.CRITICAL,
        ),
        (
            r"mongodb://[^:]{1,256}:[^@]{1,256}@[^/]{1,512}",
            "mongodb_connection_string",
            Severity.CRITICAL,
        ),
        # PostgreSQL
        (
            r"postgres://[^:]{1,256}:[^@]{1,256}@[^/]{1,512}",
            "postgres_connection_string",
            Severity.CRITICAL,
        ),
        (
            r"postgresql://[^:]{1,256}:[^@]{1,256}@[^/]{1,512}",
            "postgres_connection_string",
            Severity.CRITICAL,
        ),
        # MySQL
        (
            r"mysql://[^:]{1,256}:[^@]{1,256}@[^/]{1,512}",
            "mysql_connection_string",
            Severity.CRITICAL,
        ),
        # Redis
        (
            r"redis://[^:]{1,256}:[^@]{1,256}@[^/]{1,512}",
            "redis_connection_string",
            Severity.CRITICAL,
        ),
        (
            r"rediss://[^:]{1,256}:[^@]{1,256}@[^/]{1,512}",
            "redis_connection_string",
            Severity.CRITICAL,
        ),
        # PlanetScale
        (r"pscale_tkn_[a-zA-Z0-9_-]{43}", "planetscale_token", Severity.HIGH),
        (r"pscale_pw_[a-zA-Z0-9_-]{43}", "planetscale_password", Severity.CRITICAL),
        # ===========================================
        # Monitoring & Analytics
        # ===========================================
        # New Relic
        (r"NRAK-[A-Z0-9]{27}", "newrelic_user_key", Severity.HIGH),
        # Sentry
        (r"sntrys_[a-zA-Z0-9]{64}", "sentry_auth_token", Severity.HIGH),
        # ===========================================
        # CDN & Infrastructure
        # ===========================================
        # Cloudflare
        (r"v1\.0-[a-f0-9]{24}-[a-f0-9]{146}", "cloudflare_api_token", Severity.HIGH),
        # ===========================================
        # Productivity & Collaboration
        # ===========================================
        # Linear
        (r"lin_api_[a-zA-Z0-9]{40}", "linear_api_key", Severity.HIGH),
        # Notion
        (r"secret_[a-zA-Z0-9]{43}", "notion_integration_token", Severity.HIGH),
        (r"ntn_[a-zA-Z0-9]{50,}", "notion_token", Severity.HIGH),
        # Airtable (must be exactly 17 chars and not part of a longer identifier)
        (r"(?<![a-zA-Z0-9_])key[a-zA-Z0-9]{14}(?![a-zA-Z0-9_])", "airtable_api_key", Severity.HIGH),
        (r"pat[a-zA-Z0-9]{14}\.[a-f0-9]{64}", "airtable_pat", Severity.HIGH),
        # Asana
        (r"[0-9]/[0-9]{16}:[a-zA-Z0-9]{32}", "asana_pat", Severity.HIGH),
        # Figma
        (r"figd_[a-zA-Z0-9_-]{40,}", "figma_pat", Severity.HIGH),
        # ===========================================
        # Auth & Security
        # ===========================================
        # JWT (generic)
        (
            r"eyJ[A-Za-z0-9_-]{1,8192}\.eyJ[A-Za-z0-9_-]{1,8192}\.[A-Za-z0-9_-]{1,8192}",
            "jwt_token",
            Severity.MEDIUM,
        ),
        # Auth0
        # Okta
        (
            r"(?:okta|SSWS)\s*[:=]\s*['\"]?(00[a-zA-Z0-9]{40})['\"]?",
            "okta_api_token",
            Severity.HIGH,
        ),
        # Private keys (PEM format)
        (
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
            "private_key",
            Severity.CRITICAL,
        ),
        (r"-----BEGIN PGP PRIVATE KEY BLOCK-----", "pgp_private_key", Severity.CRITICAL),
        # SSH Keys
        # Database URLs (additional)
        (
            r"(?:mongodb|postgres|mysql|redis|amqp|rabbitmq)://[^'\"\s]{1,256}:[^'\"\s]{1,256}@[^'\"\s]{1,512}",
            "database_url",
            Severity.CRITICAL,
        ),
    ]

    # Generic assignment-context patterns (scanned against source content, not string literals)
    GENERIC_PATTERNS = [
        (
            r"['\"]?(?:api[_-]?key|apikey)['\"]?\s*[:=]\s*['\"]([a-zA-Z0-9_-]{20,})['\"]",
            "api_key",
            Severity.HIGH,
            Confidence.HIGH,
        ),
        (
            r"['\"]?(?:secret[_-]?key)['\"]?\s*[:=]\s*['\"]([a-zA-Z0-9_-]{20,})['\"]",
            "secret_key",
            Severity.HIGH,
            Confidence.HIGH,
        ),
        (
            r"['\"]?(?:session(?:[_-]?(?:id|token|key))?|sess(?:ion|id)?|jsessionid|phpsessid|connect\.sid|nextauth\.session-token|next-auth\.session-token|session_cookie|cookie_token)['\"]?\s*[:=]\s*['\"]([^'\"]{16,})['\"]",
            "session_token",
            Severity.MEDIUM,
            Confidence.MEDIUM,
        ),
        (
            r"['\"]?(?:access[_-]?token)['\"]?\s*[:=]\s*['\"]([a-zA-Z0-9_-]{20,})['\"]",
            "access_token",
            Severity.HIGH,
            Confidence.HIGH,
        ),
        (
            r"['\"]?(?:auth[_-]?token)['\"]?\s*[:=]\s*['\"]([a-zA-Z0-9_-]{20,})['\"]",
            "auth_token",
            Severity.HIGH,
            Confidence.HIGH,
        ),
        (
            r"['\"]?(?:secret|token|password|passwd|pwd)['\"]?\s*[:=]\s*['\"]([^'\"]{8,})['\"]",
            "generic_secret",
            Severity.MEDIUM,
            Confidence.HIGH,
        ),
        (
            r"['\"]?(?:auth|authorization)['\"]?\s*[:=]\s*['\"](?:Bearer |Basic )?([a-zA-Z0-9_.-]{20,})['\"]",
            "auth_header",
            Severity.MEDIUM,
            Confidence.MEDIUM,
        ),
    ]

    # Precompiled patterns (perf). Each secret entry carries a sound required-literal
    # prefilter so most non-secret string literals skip the regex entirely. Compiled with
    # the SAME flags as the original call sites (SECRET: none/case-sensitive via re.search;
    # GENERIC: re.IGNORECASE via re.finditer) so matches are byte-identical.
    _COMPILED_SECRET_PATTERNS = [
        # Disable the required-literal prefilter for case-insensitive patterns: a
        # case-sensitive substring check could wrongly skip a case-varied match (FN).
        # No current pattern is IGNORECASE, so this only future-proofs the prefilter.
        (_cp, _t, _s, None if (_cp.flags & re.IGNORECASE) else _extract_required_prefix(_p))
        for (_p, _t, _s) in SECRET_PATTERNS
        for _cp in (re.compile(_p),)
    ]
    _COMPILED_GENERIC_PATTERNS = [
        (re.compile(_p, re.IGNORECASE), _t, _s, _c) for (_p, _t, _s, _c) in GENERIC_PATTERNS
    ]
    # Fixed literal prefix(es) of each provider type, longest first (``AKIA``/``ABIA``/``ACCA``).
    _PROVIDER_PREFIXES = _provider_prefix_table(_COMPILED_SECRET_PATTERNS)

    # Exclude patterns (placeholder, test values)
    EXCLUDE_PATTERNS = [
        r"^your[-_]?(api[-_]?)?(key|token|secret)",  # your-api-key-here
        r"^xxx+",
        r".*placeholder",  # Contains placeholder anywhere
        r"^example",
        r"^test[-_]?(key|token|secret|api|value)",  # test_key, test_token, etc.
        r"^sample",
        r"^demo",
        r"^fake",
        r"^dummy",
        r"^\$\{.+\}$",  # Template variables
        r"^<.+>$",  # Placeholder brackets
        r"^process\.env\.",
        r"^import\.meta\.env\.",
        r"^ENV\[",
        r".*[-_]here$",  # Ends with -here (placeholder)
        r"^insert[-_]",  # insert-your-key
        r"^replace[-_]",  # replace-with-key
        r"^your[-_ ]",  # YOUR_DB_PASSWORD, your-client-secret
        "^[*\u2022\u25cf]{3,}$",  # ******** / bullet masks
        r"^\{\{.+\}\}$",  # {{password}} template placeholders
        r"^%\(?[A-Za-z_][A-Za-z0-9_]*\)?[sd]$",  # %(password)s format placeholders
        r"^%[A-Za-z_][A-Za-z0-9_]*%$",  # %API_TOKEN% environment placeholders
        r"^__[A-Z0-9_]+__$",  # __API_TOKEN__ build-time placeholders
        r"^(?:none|null|undefined|nil)$",
    ]
    # A well-known default password is a working credential until someone changes it, not a
    # template placeholder: exactly ``changeme`` / ``change_me`` is reported, demoted to LOW and
    # tagged; a longer value that merely starts with the word (``changeme123!``) is an ordinary
    # password and keeps its severity (R1-14).
    _DEFAULT_CREDENTIAL_VALUE = re.compile(r"change[-_ ]?me", re.IGNORECASE)
    _DEFAULT_CREDENTIAL_SEVERITY = Severity.LOW

    SESSION_CONTEXT_PATTERN = re.compile(
        r"(?:session(?:[_-]?(?:id|token|key))?|sess(?:ion|id)?|jsessionid|phpsessid|"
        r"connect\.sid|nextauth\.session-token|next-auth\.session-token|"
        r"session_cookie|cookie_token|cookie)",
        re.IGNORECASE,
    )

    _SAFE_ROLE_CONTEXT_RADIUS = 160
    _CSS_PAINT_PROPERTY_NAMES = frozenset({"fill", "stroke"})
    _ICON_PROPERTY_NAMES = frozenset({"data-icon", "glyph", "icon", "icon-name", "icon_name"})
    _ALPHABET_PROPERTY_NAMES = frozenset(
        {"alphabet", "alphabet_chars", "characters", "character_set", "charset"}
    )
    _REGEX_PROPERTY_NAMES = frozenset({"pattern", "regex", "regexp"})
    _JSON_ENUM_PROPERTY_NAMES = frozenset(
        {"action", "event", "kind", "mode", "name", "state", "status", "type", "value"}
    )
    _CSS_PAINT = re.compile(
        r"^(?:"
        r"#[0-9a-f]{3,4}|#[0-9a-f]{6}|#[0-9a-f]{8}|"
        r"var\(\s*--[A-Za-z_][A-Za-z0-9_-]*\s*\)|"
        r"url\(\s*#[A-Za-z_][A-Za-z0-9_.:-]*\s*\)|"
        r"(?:rgb|rgba|hsl|hsla)\(\s*[0-9.,%/+\s-]+\)"
        r")$",
        re.IGNORECASE,
    )
    _MIME_TYPE = re.compile(
        r"^(?:application|audio|font|image|message|model|multipart|text|video)/"
        r"[A-Za-z0-9!#$&^_.+-]+"
        r"(?:\s*;\s*[A-Za-z0-9!#$&^_.+-]+="
        r"(?:[A-Za-z0-9!#$&^_.+-]+|\"[^\"\r\n]*\"))*$",
        re.IGNORECASE,
    )
    _ICON_ATTRIBUTE_PREFIX = re.compile(
        r"\b(?:data-icon|icon|icon-name)\s*=\s*[\"']?\s*$",
        re.IGNORECASE,
    )
    _REGEXP_CALL_PREFIX = re.compile(r"(?:\bnew\s+)?\bRegExp\s*\(\s*[\"']?\s*$")
    _TELEMETRY_LABEL_CALLS = frozenset(
        {
            "analytics.capture",
            "analytics.track",
            "emitTelemetry",
            "globalThis.analytics.capture",
            "globalThis.analytics.track",
            "logEvent",
            "metrics.record",
            "telemetry.emit",
            "telemetry.record",
            "telemetry.track",
            "trackEvent",
            "window.analytics.capture",
            "window.analytics.track",
        }
    )
    _PUBLIC_CATALOG_PREFIX = re.compile(
        r"\b(?:[A-Za-z_$][A-Za-z0-9_$]*?)?"
        r"(?:action|event|kind|mode|role|state|status|type|variant)s?\b\s*=\s*\{",
        re.IGNORECASE,
    )
    _PUBLIC_ENUM_VALUE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){2,}$")
    _PUBLIC_SEPARATED_LABEL = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:[_.:-][A-Za-z0-9]+){1,}$")
    _REGEX_META = re.compile(r"[\[\](){}^$*+?|\\]")
    _MAX_SAFE_JSON_LENGTH = 4096
    _MAX_SAFE_JSON_DEPTH = 8
    _MAX_SAFE_JSON_NODES = 256
    _ENCRYPTION_KEY_PROPERTY_NAME = re.compile(
        r"^(?:(?:en|de)crypt(?:ion)?)[_-]?key$",
        re.IGNORECASE,
    )
    _LEGACY_SECRET_PROPERTY_NAME = re.compile(
        r"^(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|"
        r"client[_-]?secret|private[_-]?key|session(?:[_-]?(?:id|token|key))?|"
        r"secret|token|password|passwd|pwd|"
        r"credential(?:s|[_-]?(?:data|material))?)$",
        re.IGNORECASE,
    )
    _SEMANTIC_NAME_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
    _PATH_CREDENTIAL_WORDS = frozenset(
        {"key", "keys", "pass", "passwd", "password", "secret", "secrets", "token", "tokens"}
    )
    _CREDENTIAL_HELP_TEXT = re.compile(
        r"""(?ix)^\s*(?:
        (?:password|passwd|passcode|token|secret|credential)s?\s+
          (?:must|should|needs?\s+to|has\s+to|is\s+(?:required|invalid|too\s+(?:short|long|weak))|cannot|can't|does(?:n't|\s+not))
        |
        (?:enter|provide|choose|create|confirm|reset|update)\s+
          (?:(?:your|a|the)\s+)?(?:password|passwd|passcode|token|secret|credential)s?
        )\b"""
    )
    _CREDENTIAL_POLICY_REQUIREMENT = re.compile(
        r"(?ix)(?:\b\d+\b|\b(?:at\s+least|at\s+most|minimum|maximum|min|max)\b|"
        r"\b(?:characters?|digits?|numbers?|letters?|symbols?|uppercase|lowercase|length)\b)"
    )
    # Scheme-specific connection-string types that share an occurrence with ``database_url``.
    _CONNECTION_STRING_TYPES = frozenset(
        {
            "mongodb_connection_string",
            "postgres_connection_string",
            "mysql_connection_string",
            "redis_connection_string",
        }
    )

    # AWS publishes fixed, non-functional example credentials in its documentation and SDK samples
    # (AKIAIOSFODNN7EXAMPLE, wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY, ...). Every published example
    # access-key ID is a 20-character ID whose final seven characters are ``EXAMPLE`` and every
    # example secret ends in ``EXAMPLEKEY``; a genuine randomly generated ID ends that way with
    # probability ~32**-7. They are demoted and tagged, never dropped (INV-02).
    _AWS_DOCUMENTATION_ACCESS_KEY = re.compile(r"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{9}EXAMPLE")
    _AWS_DOCUMENTATION_SECRET_KEY = re.compile(r"[A-Za-z0-9/+]{30}EXAMPLEKEY")
    _DOCUMENTATION_EXAMPLE_SEVERITY = Severity.LOW
    # S-3c: a provider-shaped value whose generated part is a fill (``AKIAXXXXXXXXXXXXXXXX``,
    # ``ghp_000...``, one character making up half of it) is a placeholder: demoted and tagged,
    # never dropped (INV-02). A provider-generated body is random, so a fill has a negligible chance
    # on a real credential. Connection URLs and PEM headers have no generated body; their
    # placeholders are handled by the context filter.
    _PLACEHOLDER_CREDENTIAL_SEVERITY = Severity.LOW
    _PLACEHOLDER_MIN_BODY = 8
    _PLACEHOLDER_EXEMPT_TYPES = frozenset(
        {
            "database_url",
            "mongodb_connection_string",
            "mysql_connection_string",
            "postgres_connection_string",
            "redis_connection_string",
            "azure_connection_string",
            "private_key",
            "pgp_private_key",
            "slack_webhook",
            "discord_webhook",
            "jwt_token",  # an encoded JSON document, not a random generated body
        }
    )
    _AWS_ACCESS_KEY_ID = re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}")
    _AWS_SECRET_ACCESS_KEY_VALUE = re.compile(r"[A-Za-z0-9/+]{40}")
    _HEX_DIGEST = re.compile(r"[0-9A-Fa-f]{40}")
    _SEQUENTIAL_RUN_LENGTH = 6
    # Exact (separator/case-insensitive) AWS secret-access-key slot names. The typed AWS secret is
    # reported for these regardless of a paired key ID (HIGH unpaired, CRITICAL paired).
    _AWS_SECRET_SLOT_NAMES = frozenset(
        {
            "secretaccesskey",
            "awssecretaccesskey",
            "awssecretkey",
            "awssecret",
            "awsaccesssecret",
            "awsaccesskeysecret",
            "amazonsecretaccesskey",
        }
    )
    # Provider-neutral secret slot names: typed as AWS only when an AWS access-key ID is in the
    # same object literal or a lexically enclosing scope (CRITICAL).
    _PAIRED_AWS_SECRET_SLOT_NAMES = frozenset(
        {"secretkey", "secret", "accesssecret", "secretaccess", "keysecret"}
    )
    # Access-key-ID slots that may hold the ID through a variable reference (R1-17 pairing).
    _AWS_KEY_ID_SLOT_NAMES = frozenset(
        {"accesskeyid", "accesskey", "awsaccesskeyid", "awsaccesskey", "keyid", "awskeyid"}
    )
    _MAX_SECRET_AST_FACT_WORK = 2_000_000
    # Cheap source prefilters: the bounded AST fact walk runs only when its facts can matter.
    _AWS_SECRET_SLOT_HINT = re.compile(
        r"secret.?access.?key|(?:aws|amazon).?(?:access.?)?(?:key.?)?secret",
        re.IGNORECASE,
    )
    _QUOTED_AWS_SECRET_SHAPE = re.compile(r"[\"'`][A-Za-z0-9/+]{40}[\"'`]")
    _BUFFER_BASE64_HINT = re.compile(
        r"\bBuffer\s{0,4}\.\s{0,4}from\s{0,4}\(\s{0,16}[\"'][A-Za-z0-9+/=_-]{16,8192}[\"']"
        r"\s{0,16},\s{0,16}[\"']base64"
    )
    _ATOB_DIRECT_CALL_PREFIX = re.compile(
        r"\s{0,64}(?:(?:window|self|globalThis)\s{0,16}\.\s{0,16})?atob\s{0,16}\(\s{0,64}"
    )
    _CALL_ARGUMENT_SUFFIX = re.compile(r"\s{0,64},?\s{0,64}\)")
    _MAX_TRANSFORMED_DECODED_LENGTH = 16_384

    # SEC-05: credential-field vocabulary. A generic slot value made only of these words (for
    # example ``password:"password"`` or ``token:"refresh_token"``) is a field label/name, not
    # credential material.
    _CREDENTIAL_LABEL_WORDS = frozenset(
        {
            "access",
            "api",
            "apikey",
            "auth",
            "authorization",
            "bearer",
            "client",
            "credential",
            "credentials",
            "key",
            "pass",
            "passcode",
            "passphrase",
            "passwd",
            "password",
            "private",
            "pwd",
            "refresh",
            "secret",
            "session",
            "sid",
            "token",
        }
    )
    _CREDENTIAL_LABEL_QUALIFIERS = frozenset(
        {
            "account",
            "admin",
            "confirm",
            "confirmation",
            "current",
            "field",
            "form",
            "here",
            "hint",
            "id",
            "input",
            "label",
            "login",
            "my",
            "name",
            "new",
            "old",
            "placeholder",
            "repeat",
            "retype",
            "text",
            "the",
            "type",
            "user",
            "value",
            "verify",
            "your",
        }
    )
    _LABEL_WORD_SPLIT = re.compile(r"[^A-Za-z0-9]+")
    _GENERIC_SLOT_SEPARATOR = re.compile(r"[:=]")

    # SEC-08 / RT-06: obvious non-secret shapes that only ever reach the context-less entropy lane.
    _IDENTIFIER_SHAPE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,255}")
    _IDENTIFIER_TOKEN = re.compile(r"[A-Z]{2,}(?![a-z])|[A-Z]?[a-z]+|[A-Z]|[0-9]+")
    _IDENTIFIER_CREDENTIAL_WORDS = frozenset(
        {
            "apikey",
            "credential",
            "credentials",
            "passphrase",
            "passwd",
            "password",
            "secret",
            "secrets",
            "token",
            "tokens",
        }
    )
    _VOWELS = frozenset("aeiouy")
    _CONSONANT_RUN = re.compile(r"[b-df-hj-np-tv-xz]{5,}")
    _PATH_SEGMENT = re.compile(r"[A-Za-z0-9_~@$\[\]:.-]{1,128}")
    _WORD_PATH_SEGMENT = re.compile(r"[a-z0-9]{1,64}(?:[-_][a-z0-9]{1,64}){0,15}")
    _WEB_ASSET_EXTENSIONS = frozenset(
        {
            "avif", "cjs", "css", "eot", "gif", "htm", "html", "ico", "jpeg", "jpg", "js", "json",
            "jsx", "less", "map", "md", "mjs", "mp3", "mp4", "otf", "pdf", "png", "sass", "scss",
            "svg", "ts", "tsx", "ttf", "txt", "vue", "wasm", "wav", "webm", "webp", "woff",
            "woff2", "xml",
        }
    )
    _CSS_FUNCTION_NAMES = frozenset(
        {
            "attr", "calc", "clamp", "color", "color-mix", "conic-gradient", "counter",
            "counters", "cubic-bezier", "env", "hsl", "hsla", "hwb", "image-set", "lab", "lch",
            "linear-gradient", "matrix", "max", "min", "oklab", "oklch", "radial-gradient",
            "repeating-conic-gradient", "repeating-linear-gradient",
            "repeating-radial-gradient", "rgb", "rgba", "rotate", "scale", "steps",
            "translate", "translate3d", "translatex", "translatey", "url", "var",
        }
    )
    _CSS_FUNCTION_BODY_CHARACTERS = frozenset(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 \t.,%#()+-*/_:!"
    )
    _URL_SCHEME_FRAGMENT = re.compile(
        r"[a-z][a-z0-9+.-]{1,31}:(?://)?|javascript:\s{0,4}(?:void\s{0,4}\(?\s{0,4}0\s{0,4}\)?)?"
        r"\s{0,4};?",
        re.IGNORECASE,
    )
    _SELECTOR_TAG = r"[A-Za-z][A-Za-z0-9-]{0,31}"
    _SELECTOR_COMPONENT = (
        r"(?:\[[A-Za-z_][A-Za-z0-9_:-]{0,127}"
        r"(?:[~|^$*]?=(?:\"[^\"\[\]]{0,128}\"|'[^'\[\]]{0,128}'|[A-Za-z0-9_-]{1,128}))?\]"
        r"|[.#][A-Za-z_][A-Za-z0-9_-]{0,127})"
    )
    _TAG_ATTRIBUTE_SELECTOR = re.compile(r"[a-z][a-z0-9-]{0,31}" + _SELECTOR_COMPONENT + "{1,8}")
    # SEC-08 extension (large-bundle noise). A selector-list item may be a bare tag or bare
    # components; a fragment is a selector cut by string concatenation: it may start by closing an
    # attribute value and end inside an open attribute (a bare bracket, or bracket, name, operator
    # and optional opening quote). Both must also read as words (``_selector_reads_as_words``).
    _SELECTOR_ITEM = re.compile(
        "(?:" + _SELECTOR_TAG + _SELECTOR_COMPONENT + "{0,8}|" + _SELECTOR_COMPONENT + "{1,8})"
    )
    _SELECTOR_FRAGMENT = re.compile(
        r"(?:[\"']\])?(?:" + _SELECTOR_TAG + ")?" + _SELECTOR_COMPONENT + "{0,8}"
        r"(?:\[(?:[A-Za-z_][A-Za-z0-9_:-]{0,127}(?:[~|^$*]?=[\"']?)?)?)?"
    )
    # RFC 4151 tag URIs such as ``tag:yaml.org,2002:str``.
    _TAG_URI = re.compile(
        r"tag:[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,7},[0-9]{4}(?:-[0-9]{2}){0,2}:"
        r"(?:[A-Za-z][A-Za-z._/-]{0,31})?"
    )
    # Hyphen/underscore word phrases, including BEM class names (``block__element--modifier``),
    # optionally a prefix cut before the next part (``trace-viewer-network-details-``).
    _WORD_PHRASE = re.compile(
        r"[A-Za-z][A-Za-z0-9]{0,63}(?:(?:__|--|[-_])[A-Za-z0-9]{1,64}){1,15}(?:__|--|[-_])?"
    )
    _SCREAMING_SNAKE = re.compile(r"[A-Z][A-Z0-9]{0,63}(?:_[A-Z0-9]{1,64}){1,15}")
    # Code / selector-engine fragments: words joined by these characters, digits only as ``$N``.
    _SYNTAX_PLACEHOLDER = re.compile(r"\$[0-9]{1,2}")
    _SYNTAX_FRAGMENT_CHARACTERS = frozenset(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.:()=[]-_,'\"#"
    )
    _SYNTAX_PUNCTUATION = frozenset(".:()=[")
    _ALPHABETIC_RUN = re.compile(r"[A-Za-z]+")
    _IDENTIFIER_ACRONYMS = frozenset(
        {
            "ajax", "api", "aria", "ascii", "cors", "csp", "css", "csv", "dom", "gpu", "html",
            "http", "https", "id", "io", "ip", "js", "json", "jsx", "mime", "pdf", "png", "rgb",
            "rgba", "sql", "svg", "ts", "tsx", "ui", "uri", "url", "utf", "uuid", "wasm", "xhr",
            "xml", "yaml",
        }
    )
    # A digit group in a word identifier only counts when it completes one of these tokens.
    _IDENTIFIER_DIGIT_TOKENS = frozenset(
        {
            "arm64", "base32", "base36", "base58", "base62", "base64", "crc32", "float32",
            "float64", "h264", "h265", "http2", "http3", "int16", "int32", "int64", "int8",
            "ipv4", "ipv6", "md5", "mp3", "mp4", "oauth2", "sha1", "sha224", "sha256", "sha384",
            "sha512", "uint16", "uint32", "uint64", "uint8", "ucs2", "ucs4", "utf16", "utf32",
            "utf8", "vp8", "vp9", "webgl2", "win32", "win64", "x509", "zip64",
        }
    )
    # Digit-led technical tokens whose letters follow the digit (CSS ``translate3d``,
    # ``preserve-3d``; R1-12).
    _IDENTIFIER_LEADING_DIGIT_TOKENS = frozenset({"2d", "3d"})
    # Numeronyms (``i18n``) and two-token compounds (``RegExp``) count as words (SEC-08y).
    _IDENTIFIER_NUMERONYMS = frozenset({"a11y", "g11n", "i18n", "k8s", "l10n", "m17n"})
    _IDENTIFIER_COMPOUND_WORDS = frozenset({"regexp"})
    # Generated virtual-module ids: ``<words>_46<ext>_<8 hex>`` (``_46`` encodes ``.``), e.g.
    # ``locale_index_46yml_351984a2``.
    _GENERATED_MODULE_ID = re.compile(
        r"(?P<name>[A-Za-z][A-Za-z0-9]{0,63}(?:_[A-Za-z][A-Za-z0-9]{0,63}){0,15})"
        r"_46(?P<extension>[a-z][a-z0-9]{0,7})_[0-9a-f]{8}"
    )
    _MODULE_SOURCE_EXTENSIONS = frozenset({"toml", "yaml", "yml"})
    _HTML_NUMERIC_ENTITY = re.compile(r"&#([0-9]{1,5});")

    # R1-12: context-less noise classes found on bundles outside the SEC-08x/y tuning sets
    # (Playwright utilsBundle / codeMirrorModule / serverRegistry). Each is a syntax category, not a
    # word list, and each needs structure that a generated credential never has.
    # Regular-expression source text: a value is a regex fragment when it uses at least two
    # distinct regex construct kinds, at least one of them strong (backslash escape, `(?` group,
    # bounded quantifier). Weak kinds alone co-occur in random symbol passwords (`[x-y`, `)+`).
    _REGEX_STRONG_CONSTRUCT_KINDS = (
        re.compile(r"\(\?(?:[:=!]|<[=!])"),  # non-capturing / lookaround group
        re.compile(r"\\[dDsSwWbB]"),  # class escape
        re.compile(r"\\[pP]\{|\\u\{[0-9A-Fa-f]{1,6}\}|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}"),
        re.compile(r"\\[./\\()\[\]{}|^$*+?-]"),  # escaped metacharacter
        re.compile(r"\{[0-9]{1,4}(?:,[0-9]{0,4})?\}"),  # bounded quantifier
    )
    _REGEX_WEAK_CONSTRUCT_KINDS = (
        re.compile(r"\[\^|\[[^\]\[]{0,32}?[0-9A-Za-z]-[0-9A-Za-z]"),  # negated / ranged class
        re.compile(r"[\])][+*?]"),  # quantified group or class
        re.compile(r"\([^()]{0,64}\|"),  # alternation inside a group
        re.compile(r"a-z|A-Z|0-9"),  # canonical class ranges (class bodies built from strings)
    )
    _REGEX_SOURCE_MIN_KINDS = 2
    _MAX_REGEX_SOURCE_LENGTH = 4096
    # Executable / script file names in OS paths (`.../v1.0/powershell.exe`).
    _EXECUTABLE_EXTENSIONS = frozenset(
        {"app", "bat", "cmd", "com", "dll", "dylib", "exe", "msi", "ps1", "sh", "so"}
    )
    # Slash-separated name paths: method / topic / MIME-like names (`sampling/createMessage`,
    # `x-scheme-handler/http`, reverse-DNS `com.apple.LaunchServices/com.apple.launchservices.secure`).
    _NAME_PATH_SEGMENT = re.compile(r"[A-Za-z][A-Za-z0-9]{0,63}(?:[._:-][A-Za-z0-9]{1,64}){0,15}")
    _NAME_TOKEN_SPLIT = re.compile(r"[._:/-]+")
    # Command-line option (`-ExecutionPolicy`, `--no-sandbox`).
    _CLI_OPTION = re.compile(r"--?([A-Za-z][A-Za-z0-9_-]{1,127})")
    # Quoted name inside a code fragment (`require("ajv/dist/runtime/uri").default`).
    _QUOTED_NAME = re.compile(r"\"([^\"\\]{1,256})\"|'([^'\\]{1,256})'")
    _MAX_KEYWORD_LIST_LENGTH = 65_536

    def __init__(self, entropy_threshold: float = 3.5):
        self.entropy_threshold = entropy_threshold

    def match(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
    ) -> Iterator[RuleResult]:
        """Match secrets after exact provider/public span partitioning."""
        static_analysis = public_static_analysis(ir, context)
        if not static_analysis.source_binding_valid:
            return
        source_view = source_bound_ir_view(ir, context, analysis=static_analysis)
        if source_view is None:
            return
        contextual_public = dict(static_analysis.contextual_literal_matches)
        emitted_occurrences: set[tuple[str, int, int]] = set()
        emitted_provider_source_ranges: set[tuple[str, int, int]] = set()
        # Source-regex matches start inside the quote; AST literals start at the
        # quote. Canonicalize only exact, unescaped whole-literal matches so the
        # two detectors compete at one occurrence without collapsing neighbors.
        plain_literal_occurrences = {
            (literal.value, literal.line, literal.column + 1):
                (literal.value, literal.line, literal.column)
            for literal in source_view.direct_string_literals
            if literal.raw in (f'"{literal.value}"', f"'{literal.value}'")
        }
        emitted_transformed_entropy_occurrences: set[tuple[str, int, int, int, int]] = set()
        structured_assignment_ranges: set[tuple[int, int]] = set()
        entropy_candidates: list[tuple[str, _SecretStringCandidate, int, bool]] = []
        string_candidates: list[_SecretStringCandidate] = []
        seen_literal_keys: set[tuple[int, int, str]] = set()
        atob_source_signatures = frozenset(
            (candidate.encoded_value, candidate.literal_keys)
            for candidate in static_analysis.atob_candidates
        )
        classified_atob_source_signatures: set[tuple[str, frozenset[tuple[int, int, str]]]] = set()
        evaluated_public_role_signatures: set[tuple[str, frozenset[tuple[int, int, str]]]] = set()
        # Atob sources remain raw until the bounded aggregate pass proves their typed consumer.
        proven_public_role_signatures: set[
            tuple[str, frozenset[tuple[int, int, str]]]
        ] = set()
        proven_safe_role_signatures: dict[
            tuple[str, frozenset[tuple[int, int, str]]],
            SafeStringRole,
        ] = {}
        counted_safe_role_signatures: set[
            tuple[str, frozenset[tuple[int, int, str]]]
        ] = set()
        safe_string_roles = collect_safe_string_roles(
            ir,
            context,
            browser_name_candidate=lambda value: (
                self._looks_like_secret(value) and self._is_high_quality_random(value)
            ),
        )
        suppression_counts = dict.fromkeys(self._SAFE_ROLE_COUNTER_KEYS.values(), 0)
        context.metadata["secret_suppression_counts"] = suppression_counts
        telemetry_label_literal_keys = self._telemetry_label_literal_keys(ir)
        direct_static_candidates = {
            key: candidate
            for candidate in static_analysis.candidates
            if not candidate.composed
            for key in candidate.literal_keys
        }

        for literal in source_view.direct_string_literals:
            value = literal.value or ""
            literal_key = (literal.line, literal.column, value)
            if literal_key in seen_literal_keys:
                continue
            seen_literal_keys.add(literal_key)
            if (
                literal_key in static_analysis.suppressed_literal_keys
                or literal_key in static_analysis.composed_direct_literal_keys
            ):
                continue
            public_matches = contextual_public.get(literal_key)
            if public_matches is None:
                public_matches = iter_public_configuration_matches(value, context=context)
            direct_candidate = direct_static_candidates.get(literal_key)
            literal_provenance_is_usable = self._literal_provenance_is_usable(
                literal,
                ir=ir,
                context=context,
                source_offsets_are_utf16=static_analysis.source_offsets_are_utf16,
            )
            string_candidates.append(
                _SecretStringCandidate(
                    value=value,
                    line=literal.line,
                    column=literal.column,
                    ast_node_type="Literal",
                    composed=False,
                    public_matches=public_matches,
                    source_start=(
                        direct_candidate.source_start
                        if direct_candidate is not None
                        else literal.source_start
                    ),
                    source_end=(
                        direct_candidate.source_end
                        if direct_candidate is not None
                        else literal.source_end
                    ),
                    decoded_source_spans=(
                        direct_candidate.decoded_source_spans
                        if direct_candidate is not None
                        else (
                            literal.decoded_source_spans if literal_provenance_is_usable else None
                        )
                    ),
                    source_file_hash=(
                        direct_candidate.source_file_hash
                        if direct_candidate is not None
                        else (literal.source_file_hash if literal_provenance_is_usable else None)
                    ),
                    literal_keys=frozenset({literal_key}),
                    property_name=(
                        direct_candidate.property_name if direct_candidate is not None else None
                    ),
                )
            )

        for static_candidate in static_analysis.candidates:
            if not static_candidate.composed:
                continue
            string_candidates.append(
                _SecretStringCandidate(
                    value=static_candidate.value,
                    line=static_candidate.line,
                    column=static_candidate.column,
                    ast_node_type=static_candidate.ast_node_type,
                    composed=True,
                    public_matches=iter_public_configuration_matches(
                        static_candidate.value,
                        allow_legacy_storage=static_candidate.property_name
                        in {"storageBucket", "storage_bucket"},
                        context=context,
                    ),
                    source_start=static_candidate.source_start,
                    source_end=static_candidate.source_end,
                    decoded_source_spans=static_candidate.decoded_source_spans,
                    source_file_hash=static_candidate.source_file_hash,
                    literal_keys=static_candidate.literal_keys,
                    property_name=static_candidate.property_name,
                )
            )

        atob_projections = qualified_static_atob_projections(ir, context)
        credential_result_ranges = self._exact_credential_slot_ranges(
            ir.raw_ast,
            frozenset(
                result_range
                for projection in atob_projections
                if type(projection) is StaticAtobCandidate
                for result_range in projection.result_expression_ranges
            ),
        ) if static_analysis.source_binding_valid and static_analysis.authority_valid else frozenset()
        for atob_candidate in atob_projections:
            if type(atob_candidate) is EvalAtobProjectionV1:
                nested_projection: EvalAtobProjectionV1 | None = atob_candidate
                atob_composed = True
                # A nested encoded slice does not own its whole eval-source literal.
                atob_literal_keys: frozenset[tuple[int, int, str]] = frozenset()
            elif type(atob_candidate) is StaticAtobCandidate:
                nested_projection = None
                atob_composed = atob_candidate.composed
                atob_literal_keys = atob_candidate.literal_keys
            else:
                continue
            string_candidates.append(
                _SecretStringCandidate(
                    value=atob_candidate.encoded_value,
                    line=atob_candidate.line,
                    column=atob_candidate.column,
                    ast_node_type="CallExpression",
                    composed=atob_composed,
                    public_matches=iter_public_configuration_matches(
                        atob_candidate.decoded_value,
                        context=context,
                    ),
                    source_start=atob_candidate.source_start,
                    source_end=atob_candidate.source_end,
                    decoded_source_spans=atob_candidate.decoded_source_spans,
                    source_file_hash=atob_candidate.source_file_hash,
                    literal_keys=atob_literal_keys,
                    property_name=None,
                    has_exact_credential_slot=(
                        type(atob_candidate) is StaticAtobCandidate
                        and bool(credential_result_ranges.intersection(
                            atob_candidate.result_expression_ranges,
                        ))
                    ),
                    analysis_value=atob_candidate.decoded_value,
                    static_transform="atob",
                    eval_projection=nested_projection,
                )
            )

        source_text = context.source_content or ""
        want_aws_facts = bool(
            source_text
            and self._QUOTED_AWS_SECRET_SHAPE.search(source_text) is not None
            and (
                self._AWS_SECRET_SLOT_HINT.search(source_text) is not None
                or self._AWS_ACCESS_KEY_ID.search(source_text) is not None
            )
        )
        decoder_globals: set[str] = set()
        if source_text and self._BUFFER_BASE64_HINT.search(source_text) is not None:
            decoder_globals.add("Buffer")
        if any(
            type(candidate) is StaticAtobCandidate
            and not candidate.composed
            and len(candidate.literal_keys) == 1
            for candidate in static_analysis._degraded_atob_candidates
        ):
            decoder_globals.add("atob")
        # Slots that hold a const-bound string composition through a variable (computed on demand,
        # only for compositions bound to a name the file reads again: declaration + a use).
        held_composition_slots: dict[tuple[int, int, str], tuple[str, ...]] | None = None
        held_binding_names = frozenset(
            candidate.property_name
            for candidate in string_candidates
            if candidate.composed
            and candidate.property_name
            and len(ir.identifiers.get(candidate.property_name, ())) >= 2
        )
        # Typed compositions whose credential is one string literal, keyed by that literal's
        # occurrence; emitted after the literal's own typed lanes (first composition wins).
        literal_credential_results: dict[tuple[str, int, int], RuleResult] = {}
        # Unsuppressed string occurrences that are a finding of their own: string literals and
        # substitution-free templates, with the node type their own row reports.
        literal_occurrence_node_types: dict[tuple[int, int, str], str] = {
            (literal.line, literal.column, literal.value): "Literal"
            for literal in source_view.direct_string_literals
            if literal.value
        }
        literal_occurrence_node_types.update(
            ((candidate.line, candidate.column, candidate.value), candidate.ast_node_type)
            for candidate in string_candidates
            if candidate.ast_node_type == "TemplateLiteral"
            and candidate.literal_keys == frozenset({(candidate.line, candidate.column, candidate.value)})
        )
        for suppressed_key in static_analysis.suppressed_literal_keys:
            literal_occurrence_node_types.pop(suppressed_key, None)
        ast_facts = self._secret_ast_facts(
            ir.raw_ast,
            want_aws=want_aws_facts,
            decoder_globals=frozenset(decoder_globals),
            context=context,
            # Slot values behind `||` / `??` / `?:` carry no property name of their own (R3-07).
            want_slot_alternatives=bool(
                source_text
                and ("||" in source_text or "??" in source_text or "?" in source_text)
                and any(candidate.property_name is None for candidate in string_candidates)
            ),
        )
        # Encoded literals whose decoded provider credential was reported by an assumed-authority
        # decoder lane (SEC-06); their raw encoded entropy candidate is the same occurrence.
        assumed_classified_signatures: set[tuple[str, frozenset[tuple[int, int, str]]]] = set()

        for secret_candidate in string_candidates:
            analysis_value = (
                secret_candidate.analysis_value
                if secret_candidate.analysis_value is not None
                else secret_candidate.value
            )
            if len(analysis_value) < 8:
                continue
            provider_candidates = tuple(self._provider_candidates(analysis_value, context=context))
            source_signature = (secret_candidate.value, secret_candidate.literal_keys)
            if secret_candidate.static_transform == "atob" and (
                provider_candidates or secret_candidate.public_matches
            ):
                classified_atob_source_signatures.add(source_signature)
            excluded_spans: list[tuple[int, int]] = [
                (provider.start, provider.end) for provider in provider_candidates
            ]
            excluded_spans.extend(
                (public.start, public.end) for public in secret_candidate.public_matches
            )
            credential_value_spans = self._credential_query_value_spans(
                analysis_value,
                context=context,
            )

            # Query credentials are independently scored after subtracting stronger provider and
            # public spans. Their complete value spans are then removed from the whole-URL
            # residual so URL/selector exclusion cannot hide the credential or report the URL as
            # one entropy blob.
            protected_spans = sorted(excluded_spans)
            protected_index = 0
            for value_start, value_end in credential_value_spans:
                while (
                    protected_index < len(protected_spans)
                    and protected_spans[protected_index][1] <= value_start
                ):
                    protected_index += 1
                overlap_index = protected_index
                relative_protected: list[tuple[int, int]] = []
                while (
                    overlap_index < len(protected_spans)
                    and protected_spans[overlap_index][0] < value_end
                ):
                    protected_start, protected_end = protected_spans[overlap_index]
                    overlap_start = max(value_start, protected_start)
                    overlap_end = min(value_end, protected_end)
                    if overlap_start < overlap_end:
                        relative_protected.append(
                            (overlap_start - value_start, overlap_end - value_start)
                        )
                    overlap_index += 1

                query_value = analysis_value[value_start:value_end]
                for residual, relative_offset in self._secret_residuals(
                    query_value,
                    relative_protected,
                    context,
                ):
                    if len(residual) < 8 or self._is_excluded(
                        residual,
                        exact_secret_context=True,
                        source_value_is_plaintext=secret_candidate.static_transform is None,
                    ):
                        continue
                    entropy_candidates.append(
                        (
                            residual,
                            secret_candidate,
                            value_start + relative_offset,
                            True,
                        )
                    )
            excluded_spans.extend(credential_value_spans)

            # Strong provider candidates are evaluated before any whole-value placeholder, URL,
            # data-URI, or path exclusion. Those exclusions apply only to remaining candidates.
            for provider in provider_candidates:
                effective_secret_type = provider.value_type
                effective_severity = provider.severity
                effective_confidence = Confidence.HIGH
                context_override = self._session_context_override(
                    secret_type=provider.value_type,
                    literal_line=secret_candidate.line,
                    source_content=context.source_content or "",
                )
                if context_override:
                    effective_secret_type = context_override["value_type"]
                    effective_severity = context_override["severity"]
                    effective_confidence = context_override["confidence"]

                transformed = secret_candidate.static_transform == "atob"
                reported_value = secret_candidate.value if transformed else provider.value
                if transformed:
                    resolved_start = 0
                    resolved_end = len(reported_value)
                    column = secret_candidate.column
                    matched_text = reported_value
                else:
                    resolved_start = provider.start
                    resolved_end = provider.end
                    provider_column = (
                        len(secret_candidate.value[: provider.start].encode("utf-16-le", "surrogatepass")) // 2
                        if static_analysis.source_offsets_are_utf16
                        else provider.start
                    )
                    column = (
                        secret_candidate.column
                        if secret_candidate.composed
                        else secret_candidate.column + provider_column
                    )
                    matched_text = provider.matched_text
                emitted_occurrences.add((reported_value, secret_candidate.line, column))
                if not transformed and secret_candidate.source_file_hash == ir.file_hash:
                    spans = secret_candidate.decoded_source_spans or ()
                    span_index = bisect_right(spans, provider.start, key=lambda span: span.value_start) - 1
                    if span_index >= 0:
                        span = spans[span_index]
                        if span.kind == "identity" and provider.end <= span.value_end and (
                            span.source_end - span.source_start == span.value_end - span.value_start
                        ):
                            source_start = span.source_start + provider.start - span.value_start
                            source_end = source_start + provider.end - provider.start
                            if (
                                secret_candidate.source_start is not None
                                and secret_candidate.source_end is not None
                                and secret_candidate.source_start <= source_start < source_end <= secret_candidate.source_end
                                and context.source_content[source_start:source_end] == provider.value
                            ):
                                # The raw assignment regex may see source-looking
                                # text inside this literal. Only the identical
                                # physical provider span is already accounted for.
                                emitted_provider_source_ranges.add((provider.value, source_start, source_end))
                provider_metadata: dict[str, object] = {
                    "matched_text": matched_text,
                    "match_uses_capture_group": provider.uses_capture_group,
                    "matched_pattern_type": provider.value_type,
                    "contextual_type_override": (
                        effective_secret_type
                        if effective_secret_type != provider.value_type
                        else None
                    ),
                    "static_composed": secret_candidate.composed,
                    "resolved_match_start": resolved_start,
                    "resolved_match_end": resolved_end,
                }
                if transformed:
                    provider_metadata.update(
                        {
                            "static_transform": "atob",
                            # The credential as it reads once decoded. `extracted_value` stays
                            # the encoded literal because it anchors this finding's identity
                            # and its source provenance; this field is what an operator reads.
                            "decoded_credential": provider.value,
                            "decoded_value_length": len(analysis_value),
                            "decoded_value_sha256": hashlib.sha256(
                                analysis_value.encode("latin-1")
                            ).hexdigest(),
                            "decoded_match_length": len(provider.value),
                            "decoded_match_sha256": hashlib.sha256(
                                provider.value.encode("latin-1")
                            ).hexdigest(),
                            "transformed_match_start": provider.start,
                            "transformed_match_end": provider.end,
                        }
                    )
                provider_metadata.update(
                    self._decoded_source_metadata(
                        secret_candidate,
                        value_start=resolved_start,
                        value_end=resolved_end,
                        file_hash=ir.file_hash,
                    )
                )
                tags = ["secret", effective_secret_type]
                if transformed:
                    tags.extend(["encoded-source", "static-transform-atob"])
                provider_result = RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=effective_severity,
                    confidence=effective_confidence,
                    title=f"Hardcoded {effective_secret_type.replace('_', ' ').title()}",
                    description=f"Found hardcoded {effective_secret_type} in source code",
                    extracted_value=reported_value,
                    value_type=effective_secret_type,
                    line=secret_candidate.line,
                    column=column,
                    ast_node_type=secret_candidate.ast_node_type,
                    tags=tags,
                    metadata=provider_metadata,
                )
                self._apply_provider_demotions(provider_result, credential_value=provider.value)
                if secret_candidate.eval_projection is not None:
                    register_eval_secret_result(
                        ir, context, secret_candidate.eval_projection, provider_result,
                        match_start=provider.start, match_end=provider.end,
                    )
                yield provider_result

            # The typed slot binds exactly one literal (or a substitution-free template) whose
            # complete value is this candidate; composed values from several pieces never qualify.
            single_literal_key = (
                next(iter(secret_candidate.literal_keys))
                if len(secret_candidate.literal_keys) == 1
                else None
            )
            aws_slot = (
                ast_facts.aws_secret_slots.get(single_literal_key)
                if single_literal_key is not None
                and single_literal_key[2] == secret_candidate.value
                and not provider_candidates
                and secret_candidate.static_transform is None
                else None
            )
            if aws_slot is not None and self._is_aws_secret_access_key_value(
                secret_candidate.value,
                slot_name=aws_slot.slot_name,
            ):
                occurrence = (secret_candidate.value, secret_candidate.line, secret_candidate.column)
                if occurrence not in emitted_occurrences:
                    emitted_occurrences.add(occurrence)
                    yield self._aws_secret_slot_result(
                        secret_candidate,
                        aws_slot,
                        file_hash=ir.file_hash,
                    )

            candidate_location = (
                secret_candidate.line, secret_candidate.column, secret_candidate.ast_node_type,
            )
            slot_alternative = (
                None
                if secret_candidate.composed and secret_candidate.property_name
                else ast_facts.slot_alternatives.get(candidate_location)
            )
            typed_slot: str | None = None
            held_slot = False
            structured_secret = None
            slot_names = [
                candidate_slot
                for candidate_slot in (
                    secret_candidate.property_name if secret_candidate.composed else None,
                    slot_alternative[0] if slot_alternative is not None else None,
                )
                if candidate_slot
            ]
            for own_or_alternative_slot in slot_names:
                structured_secret = self._structured_assignment_secret(
                    secret_candidate,
                    provider_candidates=provider_candidates,
                    slot_name=own_or_alternative_slot,
                )
                if structured_secret is not None:
                    typed_slot = own_or_alternative_slot
                    break
            if (
                structured_secret is None
                and secret_candidate.composed
                and secret_candidate.property_name in held_binding_names
            ):
                if held_composition_slots is None:
                    held_composition_slots = self._held_composition_slots(
                        ir,
                        context,
                        static_analysis=static_analysis,
                        source_view=source_view,
                        binding_names=held_binding_names,
                    )
                for holding_slot in held_composition_slots.get(candidate_location, ()):
                    structured_secret = self._structured_assignment_secret(
                        secret_candidate,
                        provider_candidates=provider_candidates,
                        slot_name=holding_slot,
                    )
                    if structured_secret is not None:
                        typed_slot, held_slot = holding_slot, True
                        break
            if structured_secret is not None:
                secret_type, severity, confidence, credential_offset = structured_secret
                credential_value = secret_candidate.value[credential_offset:]
                # One finding per credential occurrence: when the credential is exactly one string
                # literal of the composition (`"Bearer "+"<tok>"`, or a literal declared elsewhere and
                # substituted: `const t="<tok>"; ... \`Bearer ${t}\``), the typed finding IS that
                # literal's finding, so it keeps the literal's occurrence identity and its individual
                # source context (FIX-R3S2). A credential inside a larger literal / quasi stays at the
                # composition, as the entropy lane reports composed values.
                credential_literals = [
                    key
                    for key in secret_candidate.literal_keys
                    if key[2] == credential_value and key in literal_occurrence_node_types
                ]
                at_credential_literal = len(credential_literals) == 1 and (
                    credential_literals[0][0], credential_literals[0][1],
                ) != (secret_candidate.line, secret_candidate.column)
                credential_line, credential_column, credential_node_type = (
                    (
                        credential_literals[0][0],
                        credential_literals[0][1],
                        literal_occurrence_node_types[credential_literals[0]],
                    )
                    if at_credential_literal
                    else (
                        secret_candidate.line,
                        secret_candidate.column,
                        secret_candidate.ast_node_type,
                    )
                )
                if (
                    secret_candidate.source_start is not None
                    and secret_candidate.source_end is not None
                    and secret_candidate.source_end > secret_candidate.source_start
                ):
                    structured_assignment_ranges.add(
                        (
                            secret_candidate.source_start,
                            secret_candidate.source_end,
                        )
                    )
                occurrence = (secret_candidate.value, secret_candidate.line, secret_candidate.column)
                credential_occurrence = (credential_value, credential_line, credential_column)
                if occurrence not in emitted_occurrences:
                    emitted_occurrences.add(occurrence)
                    # The credential after an authentication scheme is the same occurrence.
                    emitted_occurrences.add(
                        (credential_value, secret_candidate.line, secret_candidate.column)
                    )
                    structured_metadata: dict[str, object] = {
                        "matched_text": secret_candidate.value,
                        "match_uses_capture_group": True,
                        "matched_pattern_type": secret_type,
                        "contextual_type_override": None,
                        "static_composed": secret_candidate.composed,
                        "source_assignment_match": True,
                        "resolved_match_start": credential_offset,
                        "resolved_match_end": len(secret_candidate.value),
                    }
                    if slot_alternative is not None and typed_slot == slot_alternative[0]:
                        structured_metadata["credential_slot"] = slot_alternative[0]
                        structured_metadata["slot_value_alternative"] = slot_alternative[1]
                    if held_slot:
                        structured_metadata["credential_slot"] = typed_slot
                        structured_metadata["slot_value_held_by_binding"] = True
                    structured_metadata.update(
                        self._decoded_source_metadata(
                            secret_candidate,
                            value_start=credential_offset,
                            value_end=len(secret_candidate.value),
                            file_hash=ir.file_hash,
                        )
                    )
                    structured_result = self._apply_default_credential(
                        self._apply_documentation_example(
                            RuleResult(
                                rule_id=self.id,
                                category=self.category,
                                severity=severity,
                                confidence=confidence,
                                title=f"Hardcoded {secret_type.replace('_', ' ').title()}",
                                description=f"Found hardcoded {secret_type} in source code",
                                extracted_value=credential_value,
                                value_type=secret_type,
                                line=credential_line,
                                column=credential_column,
                                ast_node_type=credential_node_type,
                                tags=["secret", secret_type],
                                metadata=structured_metadata,
                            ),
                            credential_value=credential_value,
                        ),
                        credential_value=credential_value,
                    )
                    if at_credential_literal:
                        literal_credential_results.setdefault(credential_occurrence, structured_result)
                    else:
                        yield structured_result

            if (
                secret_candidate.static_transform is not None
                and secret_candidate.static_transform != "atob"
            ):
                continue
            for residual, offset in self._secret_residuals(
                analysis_value,
                excluded_spans,
                context,
            ):
                if len(residual) < 8 or self._is_excluded(
                    residual,
                    property_name=secret_candidate.property_name,
                    source_value_is_plaintext=secret_candidate.static_transform is None,
                ):
                    continue
                if source_signature not in evaluated_public_role_signatures:
                    evaluated_public_role_signatures.add(source_signature)
                    if not provider_candidates:
                        safe_role = self._candidate_safe_string_role(
                            secret_candidate,
                            safe_string_roles=safe_string_roles,
                        )
                        if safe_role is not None:
                            proven_safe_role_signatures[source_signature] = safe_role
                            proven_public_role_signatures.add(source_signature)
                        elif self._candidate_has_proven_public_role(
                            secret_candidate,
                            value=analysis_value,
                            source_content=context.source_content or "",
                            telemetry_label_literal_keys=telemetry_label_literal_keys,
                        ):
                            proven_public_role_signatures.add(source_signature)
                entropy_candidates.append((residual, secret_candidate, offset, False))

        # SEC-06: direct-literal decoder calls whose only uncertainty is external (00_WORKPLAN 2.1 P3).
        for assumed_result, assumed_signature in self._assumed_decoder_results(
            ir,
            context,
            static_analysis=static_analysis,
            source_view=source_view,
            qualified_projections=atob_projections,
            ast_facts=ast_facts,
            emitted_occurrences=emitted_occurrences,
        ):
            assumed_classified_signatures.add(assumed_signature)
            yield assumed_result

        # Scan source content for assignment context, but emit only exact residual candidates.
        if context.source_content:
            source_content = context.source_content
            line_starts = [0]
            line_starts.extend(
                match.end() for match in re.finditer(r"\r\n|[\n\r\u2028\u2029]", source_content)
            )
            exact_public_ranges = static_analysis.exact_public_expression_ranges
            source_coordinates = _SourceCoordinates(
                source_content,
                utf16=static_analysis.source_offsets_are_utf16,
            )
            literal_spans = _LiteralSpanIndex.build(
                source_view.direct_string_literals or tuple(ir.string_literals),
                coordinates=source_coordinates,
            )
            for pattern, secret_type, severity, confidence in self._COMPILED_GENERIC_PATTERNS:
                for match in pattern.finditer(source_content):
                    capture_index = (
                        1 if match.lastindex is not None and match.group(1) is not None else 0
                    )
                    matched_value = match.group(capture_index)
                    capture_start, capture_end = match.span(capture_index)
                    capture_coordinate_start = (
                        len(source_content[:capture_start].encode("utf-16-le", "surrogatepass")) // 2
                        if static_analysis.source_offsets_are_utf16
                        else capture_start
                    )
                    capture_coordinate_end = (
                        len(source_content[:capture_end].encode("utf-16-le", "surrogatepass")) // 2
                        if static_analysis.source_offsets_are_utf16
                        else capture_end
                    )
                    if any(
                        start <= capture_coordinate_start and capture_coordinate_end <= end
                        for start, end in exact_public_ranges
                    ):
                        continue
                    if any(
                        start <= capture_coordinate_start and capture_coordinate_end <= end
                        for start, end in structured_assignment_ranges
                    ):
                        continue

                    provider_candidates = tuple(
                        self._provider_candidates(matched_value, context=context)
                    )
                    public_matches = iter_public_configuration_matches(
                        matched_value,
                        context=context,
                    )
                    excluded_spans = [
                        (provider.start, provider.end) for provider in provider_candidates
                    ]
                    excluded_spans.extend((public.start, public.end) for public in public_matches)
                    for provider in provider_candidates:
                        absolute_start = capture_start + provider.start
                        if (provider.value, absolute_start, capture_start + provider.end) in emitted_provider_source_ranges:
                            continue
                        line_index = bisect_right(line_starts, absolute_start) - 1
                        line = line_index + 1
                        line_prefix = source_content[line_starts[line_index] : absolute_start]
                        column = (
                            len(line_prefix.encode("utf-16-le", "surrogatepass")) // 2
                            if static_analysis.source_offsets_are_utf16
                            else len(line_prefix)
                        )
                        occurrence = plain_literal_occurrences.get(
                            (provider.value, line, column), (provider.value, line, column),
                        )
                        if occurrence in emitted_occurrences:
                            continue
                        emitted_occurrences.add(occurrence)
                        effective_secret_type = provider.value_type
                        effective_severity = provider.severity
                        effective_confidence = Confidence.HIGH
                        context_override = self._session_context_override(
                            secret_type=provider.value_type,
                            literal_line=line,
                            source_content=source_content,
                        )
                        if context_override:
                            effective_secret_type = context_override["value_type"]
                            effective_severity = context_override["severity"]
                            effective_confidence = context_override["confidence"]
                        yield self._apply_provider_demotions(
                            RuleResult(
                                rule_id=self.id,
                                category=self.category,
                                severity=effective_severity,
                                confidence=effective_confidence,
                                title=(
                                    f"Hardcoded {effective_secret_type.replace('_', ' ').title()}"
                                ),
                                description=(
                                    f"Found hardcoded {effective_secret_type} in source code"
                                ),
                                extracted_value=provider.value,
                                value_type=effective_secret_type,
                                line=line,
                                column=column,
                                ast_node_type="Expression",
                                tags=["secret", effective_secret_type],
                                metadata={
                                    "matched_text": provider.matched_text,
                                    "match_uses_capture_group": provider.uses_capture_group,
                                    "matched_pattern_type": provider.value_type,
                                    "contextual_type_override": (
                                        effective_secret_type
                                        if effective_secret_type != provider.value_type
                                        else None
                                    ),
                                    "source_assignment_match": True,
                                    "resolved_match_start": provider.start,
                                    "resolved_match_end": provider.end,
                                },
                            ),
                            credential_value=provider.value,
                        )
                    # Provider tokens above are self-identifying anywhere. A generic slot value is
                    # credential evidence only when the capture is one string literal bound to a
                    # code-level key, or a complete key/value pair embedded in one literal (SEC-04).
                    if literal_spans is not None and not self._generic_slot_is_literal_bound(
                        source_content,
                        match,
                        capture_start=capture_start,
                        capture_end=capture_end,
                        spans=literal_spans,
                        coordinates=source_coordinates,
                    ):
                        continue
                    slot_name = self._generic_slot_name(source_content, match, capture_start)
                    for residual, offset in self._secret_residuals(
                        matched_value,
                        excluded_spans,
                        context,
                    ):
                        if (
                            len(residual) < 8
                            or self._is_excluded(
                                residual,
                                exact_secret_context=True,
                            )
                            or self._is_credential_label_value(residual, slot_name)
                        ):
                            continue
                        absolute_start = capture_start + offset
                        line_index = bisect_right(line_starts, absolute_start) - 1
                        line = line_index + 1
                        line_prefix = source_content[line_starts[line_index] : absolute_start]
                        column = (
                            len(line_prefix.encode("utf-16-le", "surrogatepass")) // 2
                            if static_analysis.source_offsets_are_utf16
                            else len(line_prefix)
                        )
                        occurrence = plain_literal_occurrences.get(
                            (residual, line, column), (residual, line, column),
                        )
                        if occurrence in emitted_occurrences:
                            continue
                        emitted_occurrences.add(occurrence)
                        yield self._apply_default_credential(
                            self._apply_documentation_example(
                                RuleResult(
                                    rule_id=self.id,
                                    category=self.category,
                                    severity=severity,
                                    confidence=confidence,
                                    title=f"Hardcoded {secret_type.replace('_', ' ').title()}",
                                    description=f"Found hardcoded {secret_type} in source code",
                                    extracted_value=residual,
                                    value_type=secret_type,
                                    line=line,
                                    column=column,
                                    ast_node_type="Expression",
                                    tags=["secret", secret_type],
                                    metadata={
                                        "matched_text": match.group(0),
                                        "match_uses_capture_group": capture_index != 0,
                                        "match_column": column,
                                        "residual_offset": offset,
                                        "source_assignment_match": True,
                                        "resolved_match_start": offset,
                                        "resolved_match_end": offset + len(residual),
                                    },
                                ),
                                credential_value=residual,
                            ),
                            credential_value=residual,
                        )

        # A typed composition reports at its credential literal only where that literal is still
        # unclassified: the literal's own provider / assignment / decoder classification is the
        # stronger evidence and stays the single finding; otherwise the typed row replaces the
        # literal's untyped entropy row (FIX-R3S2).
        for credential_occurrence, structured_result in literal_credential_results.items():
            if credential_occurrence in emitted_occurrences:
                continue
            emitted_occurrences.add(credential_occurrence)
            yield structured_result

        # Resolve transformed classifications before their encoded raw candidates. This keeps a
        # provider/public/transformed-secret replacement authoritative while allowing an otherwise
        # unclassified source candidate to survive until occurrence-level semantic validation.
        entropy_candidates.sort(
            key=lambda candidate: (
                candidate[1].static_transform is None
                and (candidate[1].value, candidate[1].literal_keys) in atob_source_signatures
            )
        )
        for value, entropy_candidate, offset, exact_secret_context in entropy_candidates:
            transformed = entropy_candidate.static_transform == "atob"
            reported_value = entropy_candidate.value if transformed else value
            source_signature = (entropy_candidate.value, entropy_candidate.literal_keys)
            raw_atob_source = not transformed and source_signature in atob_source_signatures
            entropy_column = (
                entropy_candidate.column
                if transformed or entropy_candidate.composed
                else entropy_candidate.column + (
                    len(entropy_candidate.value[:offset].encode("utf-16-le", "surrogatepass")) // 2
                    if static_analysis.source_offsets_are_utf16 else offset
                )
            )
            transformed_occurrence = (
                reported_value,
                entropy_candidate.line,
                entropy_column,
                offset,
                offset + len(value),
            )
            if transformed and exact_secret_context:
                if transformed_occurrence in emitted_transformed_entropy_occurrences:
                    continue
            elif (
                reported_value,
                entropy_candidate.line,
                entropy_column,
            ) in emitted_occurrences and not raw_atob_source:
                continue
            if raw_atob_source and source_signature in classified_atob_source_signatures:
                continue
            if not transformed and source_signature in assumed_classified_signatures:
                continue
            if (
                not transformed
                and offset == 0
                and value == entropy_candidate.value
                and entropy_candidate.literal_keys
                and entropy_candidate.literal_keys <= static_analysis.eval_source_literal_keys
            ):
                continue
            if match_feature_flag_key(value) is not None:
                if transformed:
                    classified_atob_source_signatures.add(source_signature)
                continue
            if not self._looks_like_secret(value) or not self._is_high_quality_random(value):
                continue
            if not exact_secret_context and source_signature in proven_public_role_signatures:
                should_suppress = True
                canary_request = context.secret_suppression_canary
                if canary_request is not None:
                    from bundleInspector.core.secret_suppression_canary import (
                        evaluate_secret_suppression_canary,
                        record_secret_suppression_canary_decision,
                    )

                    canary_decision = evaluate_secret_suppression_canary(
                        canary_request,
                        candidate_value=reported_value,
                        file_hash=entropy_candidate.source_file_hash or context.file_hash,
                        source_start=entropy_candidate.source_start,
                        source_end=entropy_candidate.source_end,
                        report_id=context.canary_report_id,
                        report_revision=context.canary_report_revision,
                    )
                    if not canary_decision.use_legacy:
                        record_secret_suppression_canary_decision(
                            context.metadata,
                            request=canary_request,
                            decision=canary_decision,
                        )
                        should_suppress = canary_decision.production_suppression
                if should_suppress:
                    safe_role = proven_safe_role_signatures.get(source_signature)
                    if (
                        safe_role is not None
                        and source_signature not in counted_safe_role_signatures
                    ):
                        counter_key = self._SAFE_ROLE_COUNTER_KEYS.get(safe_role, f"safe_{safe_role.value}")
                        suppression_counts[counter_key] = suppression_counts.get(counter_key, 0) + 1
                        counted_safe_role_signatures.add(source_signature)
                    continue

            entropy = self._calculate_entropy(value)
            normalized = self._calculate_normalized_entropy(value)
            bigram = self._calculate_bigram_entropy(value)
            diversity = self._calculate_char_class_diversity(value)

            confidence = Confidence.LOW
            if normalized > 0.85 and diversity >= 3:
                confidence = Confidence.MEDIUM
            if normalized > 0.9 and bigram > 3.0 and diversity >= 3:
                confidence = Confidence.HIGH

            tags = ["secret", "entropy"]
            entropy_metadata: dict[str, object] = {
                "entropy": entropy,
                "normalized_entropy": normalized,
                "bigram_entropy": bigram,
                "char_class_diversity": diversity,
            }
            # Entropy alone does not prove a credential role. Keep the candidate, but require
            # an exact semantic slot before retaining elevated confidence; nearby words can
            # belong to unrelated arguments, comments, or entries in a bundled string table.
            if not exact_secret_context and not self._candidate_has_secret_context(
                entropy_candidate,
            ):
                if not transformed and self._is_obvious_non_secret_shape(value):
                    # SEC-08/RT-06: identifier, asset/word path, CSS function, URL-scheme fragment
                    # or tag[attr] selector without any credential slot is not credential material.
                    continue
                if (
                    not transformed
                    and offset == 0
                    and value == entropy_candidate.value
                    and not entropy_candidate.composed
                    and len(entropy_candidate.literal_keys) == 1
                    and self._names_program_code(
                        value, source_view.identifiers, source_view.property_names,
                    )
                ):
                    # R1-12: a program name (`"$ZodCheckMaxSize"` for `var $ZodCheckMaxSize`,
                    # `"writeBigUInt64BE"` for `Buffer.prototype.writeBigUInt64BE`).
                    continue
                confidence = Confidence.LOW
                tags.append("entropy-no-context")
                entropy_metadata["downgrade_reason"] = "no_secret_context"
            entropy_metadata["static_composed"] = entropy_candidate.composed
            resolved_start = 0 if transformed else offset
            resolved_end = len(reported_value) if transformed else offset + len(value)
            entropy_metadata["resolved_match_start"] = resolved_start
            entropy_metadata["resolved_match_end"] = resolved_end
            if transformed:
                decoded_value = entropy_candidate.analysis_value
                if decoded_value is None:
                    continue
                entropy_metadata.update(
                    {
                        "static_transform": "atob",
                        # The credential as it reads once decoded. `extracted_value` stays
                        # the encoded literal because it anchors this finding's identity
                        # and its source provenance; this field is what an operator reads.
                        "decoded_credential": value,
                        "decoded_value_length": len(decoded_value),
                        "decoded_value_sha256": hashlib.sha256(
                            decoded_value.encode("latin-1")
                        ).hexdigest(),
                        "decoded_match_length": len(value),
                        "decoded_match_sha256": hashlib.sha256(value.encode("latin-1")).hexdigest(),
                        "transformed_match_start": offset,
                        "transformed_match_end": offset + len(value),
                    }
                )
                tags.extend(["encoded-source", "static-transform-atob"])
            entropy_metadata.update(
                self._decoded_source_metadata(
                    entropy_candidate,
                    value_start=resolved_start,
                    value_end=resolved_end,
                    file_hash=ir.file_hash,
                )
            )
            if transformed:
                classified_atob_source_signatures.add(source_signature)

            entropy_result = RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.MEDIUM,
                confidence=confidence,
                title="Potential Hardcoded Secret",
                description=f"High-entropy string found (entropy: {entropy:.2f}, normalized: {normalized:.2f})",
                extracted_value=reported_value,
                value_type="potential_secret",
                line=entropy_candidate.line,
                column=entropy_column,
                ast_node_type=entropy_candidate.ast_node_type,
                tags=tags,
                metadata=entropy_metadata,
            )
            self._apply_documentation_example(entropy_result, credential_value=value)
            if entropy_candidate.eval_projection is not None:
                register_eval_secret_result(
                    ir, context, entropy_candidate.eval_projection, entropy_result,
                    match_start=offset, match_end=offset + len(value),
                )
            yield entropy_result
            if transformed and exact_secret_context:
                emitted_transformed_entropy_occurrences.add(transformed_occurrence)
            else:
                emitted_occurrences.add((reported_value, entropy_candidate.line, entropy_column))

    def _structured_assignment_secret(
        self,
        candidate: _SecretStringCandidate,
        *,
        provider_candidates: tuple[_ProviderCandidate, ...],
        slot_name: str | None,
    ) -> tuple[str, Severity, Confidence, int] | None:
        """Type a static value held by a credential slot like the raw-source scan types a string.

        ``slot_name`` is the slot of a composed value (template / ``+`` concatenation) or of one
        static alternative of ``x || v`` / ``x ?? v`` / ``c ? v1 : v2`` (R3-07). Returns the type,
        severity, confidence and the offset of the credential in the value (after an
        ``Authorization`` scheme such as ``Bearer ``).
        """
        if (
            not slot_name
            or candidate.static_transform is not None
            or provider_candidates
        ):
            return None
        typed = self._slot_value_secret(slot_name, candidate.value)
        if typed is None:
            return None
        offset = typed[3]
        credential = candidate.value[offset:]
        if (
            self._is_excluded(credential, property_name=slot_name)
            or self._is_credential_label_value(credential, slot_name)
            # A validated public configuration value (`<n>-<id>.apps.googleusercontent.com`) is
            # never a slot credential; the plain-string scan excludes the same spans.
            or any(match.end > offset for match in candidate.public_matches)
        ):
            return None
        return typed

    # A credential slot's value may name its HTTP authentication scheme (`Authorization` headers);
    # the credential is the text after it, as the `auth_header` pattern captures in plain strings.
    _AUTH_SCHEME_PREFIX = re.compile(r"(?:bearer|basic) ", re.IGNORECASE)
    _MAX_SLOT_NAME_LENGTH = 128

    def _slot_value_secret(
        self,
        slot_name: str,
        value: str,
    ) -> tuple[str, Severity, Confidence, int] | None:
        """Run the generic slot patterns on ``<slot>="<value>"`` exactly like the raw scan.

        The credential keyword may begin inside the slot name (``X-API-Key``, ``REACT_APP_API_KEY``)
        as the raw scan's ``finditer`` accepts it (R1-03), so every suffix of the name is tried
        (bounded by ``_MAX_SLOT_NAME_LENGTH``). The capture must be the whole value or the value
        after an authentication scheme prefix.
        """
        if not slot_name or len(slot_name) > self._MAX_SLOT_NAME_LENGTH or '"' in value:
            return None
        synthetic = f'{slot_name}="{value}"'
        for pattern, secret_type, severity, confidence in self._COMPILED_GENERIC_PATTERNS:
            for start in range(len(slot_name)):
                match = pattern.fullmatch(synthetic, start)
                if match is None:
                    continue
                capture_index = (
                    1 if match.lastindex is not None and match.group(1) is not None else 0
                )
                captured = match.group(capture_index)
                offset = len(value) - len(captured)
                if captured == value or (
                    offset > 0
                    and value.endswith(captured)
                    and self._AUTH_SCHEME_PREFIX.fullmatch(value[:offset]) is not None
                ):
                    return secret_type, severity, confidence, offset
        return None

    _MAX_HELD_SLOT_NAMES = 8

    def _held_composition_slots(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        *,
        static_analysis: PublicStaticAnalysis,
        source_view: SourceBoundIRView,
        binding_names: frozenset[str],
    ) -> dict[tuple[int, int, str], tuple[str, ...]]:
        """Slots whose value is a variable bound once to a string composition (FIX-R3S2).

        ``const header = "Bearer " + token; fetch(u, {headers: {authorization: header}})``: the
        composition is the slot's value, exactly like the inline spelling. Only a template / ``+``
        composition is followed (a variable bound directly to a literal is declared use, which the
        source-context lane reports without promotion), and only through a variable named in
        ``binding_names`` (the declared names of the file's static compositions). Bindings come
        from the shared syntax index (one declaration, never written, no forward reference); an
        unavailable index or an exhausted budget yields no slots, so the values stay in the
        existing lanes. The caller's static analysis and source-bound view are handed to the index
        (as request sites do), so it is not authenticated against the AST a second time.
        """
        from bundleInspector.rules.source_syntax import (
            SyntaxBudgetExceeded,
            record_syntax_incomplete,
            syntax_index,
        )

        index = syntax_index(ir, context, analysis=static_analysis, view=source_view)
        facts = None if index is None else index.session()
        if facts is None or facts.dynamic_scope:
            return {}
        held: dict[tuple[int, int, str], list[str]] = {}
        try:
            for kind in sorted(self._SLOT_BINDING_KINDS):
                for node in facts.nodes_by_type.get(kind, ()):
                    binding = self._slot_binding(node)
                    if binding is None:
                        continue
                    slot_name, value = binding
                    if (
                        type(value) is not dict
                        or value.get("type") != "Identifier"
                        or value.get("name") not in binding_names
                    ):
                        continue
                    initializer = facts.initializer(value)
                    if not isinstance(initializer, dict) or not (
                        initializer.get("type") == "TemplateLiteral"
                        or initializer.get("type") == "BinaryExpression"
                        and initializer.get("operator") == "+"
                    ):
                        continue
                    start = (initializer.get("loc") or {}).get("start")
                    if type(start) is not dict:
                        continue
                    line, column = start.get("line"), start.get("column")
                    if type(line) is not int or type(column) is not int:
                        continue
                    names = held.setdefault((line, column, str(initializer["type"])), [])
                    if slot_name not in names and len(names) < self._MAX_HELD_SLOT_NAMES:
                        names.append(slot_name)
        except SyntaxBudgetExceeded as error:
            record_syntax_incomplete(context, str(error))
            return {}
        return {location: tuple(names) for location, names in held.items()}

    _SLOT_BINDING_KINDS = frozenset({"Property", "VariableDeclarator", "AssignmentExpression"})
    _SLOT_ALTERNATIVE_LEAF_TYPES = frozenset({"Literal", "TemplateLiteral", "BinaryExpression"})
    _MAX_SLOT_ALTERNATIVE_DEPTH = 8

    def _collect_slot_alternatives(
        self,
        node: dict[str, Any],
        alternatives: dict[tuple[int, int, str], tuple[str, str]],
    ) -> None:
        """Record the static alternatives of a slot value behind ``||`` / ``??`` / ``?:`` (R3-07).

        ``apiKey: window.ENV_API_KEY || "<key>"`` / ``key: c ? "<k1>" : "<k2>"``: whichever operand
        is chosen at run time is the slot's value, so each literal / template / concatenation
        operand is held by the slot. The test of a conditional is never a value. Nesting is bounded.
        """
        binding = self._slot_binding(node)
        if binding is None:
            return
        name, value = binding
        pending: list[tuple[object, str | None, int]] = [(value, None, 0)]
        while pending:
            current, operator, depth = pending.pop()
            if type(current) is not dict or depth > self._MAX_SLOT_ALTERNATIVE_DEPTH:
                continue
            kind = current.get("type")
            if kind == "LogicalExpression" and current.get("operator") in {"||", "??"}:
                logical = str(current["operator"])
                pending.append((current.get("right"), logical, depth + 1))
                pending.append((current.get("left"), logical, depth + 1))
            elif kind == "ConditionalExpression":
                pending.append((current.get("alternate"), "?:", depth + 1))
                pending.append((current.get("consequent"), "?:", depth + 1))
            elif operator is not None and kind in self._SLOT_ALTERNATIVE_LEAF_TYPES:
                start = (current.get("loc") or {}).get("start")
                if type(start) is dict:
                    line, column = start.get("line"), start.get("column")
                    if type(line) is int and type(column) is int:
                        alternatives.setdefault((line, column, str(kind)), (name, operator))

    def _generic_slot_is_literal_bound(
        self,
        source: str,
        match: re.Match[str],
        *,
        capture_start: int,
        capture_end: int,
        spans: _LiteralSpanIndex,
        coordinates: _SourceCoordinates,
    ) -> bool:
        """Return whether a raw-source generic slot match is one key/value pair (SEC-04).

        Accepted shapes: (a) the value is exactly one parser string literal whose key is code (an
        identifier, or one quoted property-key literal) - ``password: "..."``, ``token = '...'``,
        ``"X-API-Key": "..."``, ``"db_password": "..."``; (b) the complete key/value text is
        embedded in the body of one literal (JSON/config text inside a string). A key token inside
        another literal (``"...?token=" + t; f("...")``) or a capture that crosses literal
        boundaries is not a slot, and neither is a quoted literal in a conditional branch
        (``c ? "X-API-Key" : "..."``).

        The credential keyword of the generic patterns can begin inside a quoted key
        (``"X-API-Key"``, ``"REACT_APP_API_KEY"``, ``"smtp_password"``); the key is then the literal
        whose body contains the match start, and it must close before the slot separator (R1-03).
        """
        match_start = coordinates.to_offset(match.start())
        enclosing = spans.body_containing(match_start)
        if enclosing is not None and coordinates.to_offset(match.end()) <= enclosing.body_end:
            return True
        if capture_end >= len(source) or source[capture_end] not in "\"'":
            return False
        prefix = source[match.start() : capture_start]
        quote_offset = max(prefix.rfind('"'), prefix.rfind("'"))
        if quote_offset < 0:
            return False
        value_literal = spans.starting_at(coordinates.to_offset(match.start() + quote_offset))
        if (
            value_literal is None
            or value_literal.template
            or value_literal.end != coordinates.to_offset(capture_end + 1)
        ):
            return False
        if enclosing is None and source[match.start()] not in "\"'":
            return True
        separator = self._GENERIC_SLOT_SEPARATOR.search(
            source,
            match.start(),
            match.start() + quote_offset,
        )
        key_literal = enclosing if enclosing is not None else spans.starting_at(match_start)
        return (
            separator is not None
            and key_literal is not None
            and not key_literal.template
            and key_literal.end <= coordinates.to_offset(separator.start())
            and not self._literal_is_conditional_branch(source, key_literal, coordinates)
        )

    _MAX_CONDITIONAL_BRANCH_LOOKBACK = 1024

    @classmethod
    def _literal_is_conditional_branch(
        cls,
        source: str,
        literal: _LiteralSpan,
        coordinates: _SourceCoordinates,
    ) -> bool:
        """Whether a quoted literal is the consequent of ``?:`` rather than a property key.

        ``c ? "X-API-Key" : "Authorization"`` selects between two values; only an object-literal
        key is followed by its value. The look-back skips at most a bounded whitespace run.
        """
        index = coordinates.to_index(literal.start)
        if index is None:
            return False
        lower_bound = max(0, index - cls._MAX_CONDITIONAL_BRANCH_LOOKBACK)
        position = index - 1
        while position >= lower_bound and source[position].isspace():
            position -= 1
        return position >= lower_bound and source[position] == "?"

    def _generic_slot_name(
        self,
        source: str,
        match: re.Match[str],
        capture_start: int,
    ) -> str | None:
        separator = self._GENERIC_SLOT_SEPARATOR.search(source, match.start(), capture_start)
        if separator is None:
            return None
        name = source[match.start() : separator.start()].strip().strip("\"'").strip()
        return name or None

    @classmethod
    def _semantic_words(cls, text: str) -> tuple[str, ...]:
        separated = cls._SEMANTIC_NAME_BOUNDARY.sub(" ", text)
        return tuple(word.casefold() for word in cls._LABEL_WORD_SPLIT.split(separated) if word)

    @classmethod
    def _is_credential_label_value(cls, value: str, slot_name: str | None) -> bool:
        """Return whether a generic slot value is the field's own name/label (SEC-05)."""
        if not value or len(value) > 96:
            return False
        words = cls._semantic_words(value)
        if not words:
            return False
        if slot_name:
            slot_words = cls._semantic_words(slot_name)
            if slot_words and "".join(words) == "".join(slot_words):
                return True
        return any(word in cls._CREDENTIAL_LABEL_WORDS for word in words) and all(
            word in cls._CREDENTIAL_LABEL_WORDS or word in cls._CREDENTIAL_LABEL_QUALIFIERS
            for word in words
        )

    @classmethod
    def _is_aws_documentation_example(cls, value: str) -> bool:
        return (
            cls._AWS_DOCUMENTATION_ACCESS_KEY.fullmatch(value) is not None
            or cls._AWS_DOCUMENTATION_SECRET_KEY.fullmatch(value) is not None
        )

    def _apply_documentation_example(
        self,
        result: RuleResult,
        *,
        credential_value: str,
    ) -> RuleResult:
        """Demote and tag a published AWS documentation example credential (SEC-01, INV-02)."""
        if not self._is_aws_documentation_example(credential_value):
            return result
        original_severity = result.severity
        if _SEVERITY_RANK[original_severity] > _SEVERITY_RANK[self._DOCUMENTATION_EXAMPLE_SEVERITY]:
            result.severity = self._DOCUMENTATION_EXAMPLE_SEVERITY
        if "documentation_example" not in result.tags:
            result.tags.append("documentation_example")
        result.metadata.update(
            {
                "documentation_example": True,
                "documentation_example_provider": "aws",
                "pre_demotion_severity": original_severity.value,
            }
        )
        result.description = (
            f"{result.description} (published AWS documentation example credential; "
            "not a functional key)"
        )
        return result

    def _is_placeholder_provider_value(self, value: str, value_type: str) -> bool:
        """Provider-shaped value whose generated body is a placeholder fill (S-3c)."""
        if value_type in self._PLACEHOLDER_EXEMPT_TYPES:
            return False
        body = value
        for prefix in self._PROVIDER_PREFIXES.get(value_type, ()):
            if value.startswith(prefix):
                body = value[len(prefix):]
                break
        compact = "".join(character for character in body if character.isalnum())
        if len(compact) < self._PLACEHOLDER_MIN_BODY:
            return False
        folded = compact.casefold()
        dominant = max(folded.count(character) for character in set(folded))
        # Fill: ``XXXX...``, ``0000...1``, or one character making up half of the body.
        return len(set(folded)) <= 2 or dominant * 2 >= len(folded)

    def _apply_placeholder_credential(self, result: RuleResult, *, credential_value: str) -> RuleResult:
        """Demote and tag a provider-shaped placeholder (``AKIAXXXXXXXXXXXXXXXX``), never drop it."""
        value_type = str((result.metadata or {}).get("matched_pattern_type") or result.value_type)
        if not self._is_placeholder_provider_value(credential_value, value_type):
            return result
        original_severity = result.severity
        if _SEVERITY_RANK[original_severity] > _SEVERITY_RANK[self._PLACEHOLDER_CREDENTIAL_SEVERITY]:
            result.severity = self._PLACEHOLDER_CREDENTIAL_SEVERITY
        if "placeholder_credential" not in result.tags:
            result.tags.append("placeholder_credential")
        result.metadata["placeholder_credential"] = True
        # An earlier demotion (documentation example) already recorded the original severity.
        result.metadata.setdefault("pre_demotion_severity", original_severity.value)
        result.description = (
            f"{result.description} (placeholder fill in the generated part; not a functional "
            "credential)"
        )
        return result

    def _apply_provider_demotions(self, result: RuleResult, *, credential_value: str) -> RuleResult:
        """Documentation-example (SEC-01) and placeholder (S-3c) demotions of a provider result."""
        return self._apply_placeholder_credential(
            self._apply_documentation_example(result, credential_value=credential_value),
            credential_value=credential_value,
        )

    def _apply_default_credential(
        self,
        result: RuleResult,
        *,
        credential_value: str,
    ) -> RuleResult:
        """Demote and tag a well-known default password such as ``changeme`` (R1-14).

        The value works wherever nobody replaced it, so it is reported (never dropped), but a bare
        default without a target is low-impact: LOW severity, tag and metadata ``default_credential``.
        """
        if self._DEFAULT_CREDENTIAL_VALUE.fullmatch(credential_value) is None:
            return result
        original_severity = result.severity
        if _SEVERITY_RANK[original_severity] > _SEVERITY_RANK[self._DEFAULT_CREDENTIAL_SEVERITY]:
            result.severity = self._DEFAULT_CREDENTIAL_SEVERITY
        if "default_credential" not in result.tags:
            result.tags.append("default_credential")
        result.metadata.update(
            {
                "default_credential": True,
                "pre_demotion_severity": original_severity.value,
            }
        )
        result.description = (
            f"{result.description} (well-known default password; functional only where it was "
            "never changed)"
        )
        return result

    def _is_obvious_non_secret_shape(self, value: str) -> bool:
        """Shapes that are never credential material (SEC-08 / RT-06).

        Only consulted for context-less entropy candidates, i.e. values that would otherwise be
        emitted as LOW ``entropy-no-context`` noise. The SEC-08 extension for large bundles adds
        dotted identifiers, word phrases, CSS selector lists and concatenation fragments, RFC 4151
        tag URIs, code / selector-engine fragments made of words, and charset tables. SEC-08y adds
        BEM class names, colon-namespaced hook names, identifier lists, generated module ids and
        ``$N`` / HTML-entity replacement templates around those shapes. Opaque random
        blobs contain digits, mixed-case fragments, ``+``/``=`` or no pronounceable words, so they
        never satisfy these grammars; credential vocabulary keeps a value in the lane.
        """
        return (
            self._is_word_identifier(value)
            or self._is_word_or_asset_path(value)
            or self._is_css_function(value)
            or self._URL_SCHEME_FRAGMENT.fullmatch(value) is not None
            or ("[" in value and self._TAG_ATTRIBUTE_SELECTOR.fullmatch(value) is not None)
            or self._is_dotted_identifier_path(value)
            or self._is_word_phrase(value)
            or self._is_selector_list_or_fragment(value)
            or self._TAG_URI.fullmatch(value) is not None
            or self._is_word_syntax_fragment(value)
            or self._is_character_alphabet(value)
            or self._is_namespaced_name(value)
            or self._is_identifier_list(value)
            or self._is_generated_module_id(value)
            or self._is_replacement_template(value)
            or self._is_regex_source_fragment(value)
            or self._is_name_path(value)
            or self._is_cli_option(value)
            or self._is_keyword_list(value)
            or self._is_natural_language_text(value)
        )

    def _is_regex_source_fragment(self, value: str) -> bool:
        """Regular-expression source text, also cut by concatenation (R1-12).

        ``(?:[01]\\d|2[0-3]):[0-5]\\d``, ``^(\\p{Emoji_Component})+$``, ``){5}[0-9a-f]{2}$``,
        ``a-zA-Z0-9_\\u{AD}...``: two distinct construct kinds, at least one strong (group syntax,
        class / unicode escapes, escaped metacharacters, bounded quantifiers) besides weak ones
        (ranged classes, quantified groups, alternation, class ranges), never occur
        together in a generated credential.
        """
        if len(value) > self._MAX_REGEX_SOURCE_LENGTH:
            return False
        strong = sum(
            1 for construct in self._REGEX_STRONG_CONSTRUCT_KINDS if construct.search(value)
        )
        if strong == 0:
            return False
        return strong >= self._REGEX_SOURCE_MIN_KINDS or any(
            construct.search(value) for construct in self._REGEX_WEAK_CONSTRUCT_KINDS
        )

    def _is_name_path(self, value: str) -> bool:
        """Slash-separated names: method / topic / handler / reverse-DNS paths (R1-12).

        ``sampling/createMessage``, ``io.modelcontextprotocol/related-task``,
        ``x-scheme-handler/http``. Every segment is a letter-initial name and all tokens together
        read as words (credential vocabulary and non-technical digits keep the value in the lane);
        base64 secrets with ``/`` have no word segments.
        """
        segments = value.strip("/").split("/")
        if not 2 <= len(segments) <= 16 or any(
            self._NAME_PATH_SEGMENT.fullmatch(segment) is None for segment in segments
        ):
            return False
        tokens = [
            token
            for part in self._NAME_TOKEN_SPLIT.split(value)
            if part
            for token in self._IDENTIFIER_TOKEN.findall(part)
        ]
        # Four-letter words: random base64 segments yield short pronounceable fragments.
        return self._tokens_are_words(tokens)

    def _is_cli_option(self, value: str) -> bool:
        """Command-line option such as ``-ExecutionPolicy`` or ``--disable-gpu`` (R1-12)."""
        match = self._CLI_OPTION.fullmatch(value)
        if match is None:
            return False
        name = match.group(1)
        return self._is_word_identifier(name) or self._is_word_phrase(name)

    def _is_keyword_list(self, value: str) -> bool:
        """Dot-joined keyword table that a tokenizer splits (CodeMirror mode lists, R1-12).

        ``width.min-width.max-width...``, ``abs.all.any.bin.bool...``: at least three items, each an
        identifier or word phrase, all tokens reading as words.
        """
        if "." not in value or len(value) > self._MAX_KEYWORD_LIST_LENGTH:
            return False
        items = value.split(".")
        if len(items) < 3 or any(
            not item
            or (
                self._IDENTIFIER_SHAPE.fullmatch(item) is None
                and self._WORD_PHRASE.fullmatch(item) is None
            )
            for item in items
        ):
            return False
        tokens = [
            token
            for item in items
            for part in re.split(r"[-_]", item)
            if part
            for token in self._IDENTIFIER_TOKEN.findall(part)
        ]
        return self._tokens_are_words(tokens, min_word_length=3)

    @staticmethod
    def _is_natural_language_text(value: str) -> bool:
        """Text written with non-ASCII letters (``base64url`` + Japanese words, i18n messages).

        Generated credentials are ASCII; two or more non-ASCII letters mark human-language text.
        """
        non_ascii_letters = 0
        for character in value:
            if ord(character) > 127 and character.isalpha():
                non_ascii_letters += 1
                if non_ascii_letters >= 2:
                    return True
        return False

    @classmethod
    def _is_pronounceable_word(cls, token: str) -> bool:
        lowered = token.casefold()
        return (
            any(character in cls._VOWELS for character in lowered)
            and cls._CONSONANT_RUN.search(lowered) is None
        )

    def _tokens_are_words(self, tokens: list[str], *, min_word_length: int = 4) -> bool:
        """Whether identifier tokens read as words rather than as an opaque blob.

        At least 70 % of the letters must belong to pronounceable words of ``min_word_length`` or
        more letters, known acronyms (``HTML``), technical digit tokens (``Base64``), numeronyms
        (``i18n``) or compounds (``RegExp``). Credential
        vocabulary keeps the value in the noise lane, and so does every other digit group:
        word+digit strings (``AlphaCredential123``) can be passwords.
        """
        lowered = [token.casefold() for token in tokens]
        if any(token in self._IDENTIFIER_CREDENTIAL_WORDS for token in lowered):
            return False
        technical: set[int] = set()
        for index in range(len(tokens) - 1):
            if lowered[index] + lowered[index + 1] in self._IDENTIFIER_COMPOUND_WORDS:
                technical.update((index, index + 1))
        for index, token in enumerate(tokens):
            if not token.isdigit():
                continue
            if (
                0 < index < len(tokens) - 1
                and lowered[index - 1] + token + lowered[index + 1] in self._IDENTIFIER_NUMERONYMS
            ):
                technical.update((index - 1, index + 1))
                continue
            if (
                index < len(tokens) - 1
                and token + lowered[index + 1] in self._IDENTIFIER_LEADING_DIGIT_TOKENS
                # CSS-style lowercase names only: `translate3d`, `preserve-3d` (part start).
                and (
                    index == 0
                    or (
                        tokens[index - 1].islower()
                        and len(tokens[index - 1]) >= 4
                        and self._is_pronounceable_word(tokens[index - 1])
                    )
                )
            ):
                technical.add(index + 1)
                continue
            previous = index - 1
            if (
                previous < 0
                or not tokens[previous].isalpha()
                or lowered[previous] + token not in self._IDENTIFIER_DIGIT_TOKENS
            ):
                return False
            technical.add(previous)
        letters = 0
        worded = 0
        for index, token in enumerate(tokens):
            if not token.isalpha():
                continue
            letters += len(token)
            if (
                index in technical
                or lowered[index] in self._IDENTIFIER_ACRONYMS
                or (len(token) >= min_word_length and self._is_pronounceable_word(token))
            ):
                worded += len(token)
        return letters > 0 and worded * 10 >= letters * 7

    def _is_word_identifier(self, value: str) -> bool:
        """camelCase / snake_case / SCREAMING_SNAKE identifier made only of words.

        Acronyms and technical digit tokens count as words (``dangerouslySetInnerHTML``,
        ``supportZip64SplitFile``). Whole numeric segments are accepted only in SCREAMING_SNAKE
        constants with at least two word segments (``KEY_OVER_1024_CHARS``). Any other digit or
        credential vocabulary (``AlphaCredential123``, ``mySecretPassword``) keeps the value in the
        noise lane: word+digit and passphrase-like strings can be real credentials.
        """
        if self._IDENTIFIER_SHAPE.fullmatch(value) is None:
            return False
        if self._SCREAMING_SNAKE.fullmatch(value) is not None:
            # Underscores are explicit word boundaries, so three-letter words count
            # (``WS_ERR_TOO_MANY_BUFFERED_PARTS``, R1-12); digit rules are unchanged.
            segments = value.split("_")
            words = [segment for segment in segments if segment.isalpha()]
            if len(words) >= 2 and all(
                segment.isalpha() or segment.isdigit() for segment in segments
            ):
                return self._tokens_are_words(words, min_word_length=3)
            return self._tokens_are_words(
                self._IDENTIFIER_TOKEN.findall(value), min_word_length=3
            )
        return self._tokens_are_words(self._IDENTIFIER_TOKEN.findall(value))

    def _is_dotted_identifier_path(self, value: str) -> bool:
        """Namespaced identifier such as ``react.memo_cache_sentinel``."""
        parts = value.split(".")
        return 2 <= len(parts) <= 8 and all(self._is_word_identifier(part) for part in parts)

    def _is_word_phrase(self, value: str) -> bool:
        """Hyphen/underscore word phrase (``unstable_legacy-backwards``), or such a phrase cut
        before its next part (``trace-viewer-network-details-``)."""
        if self._WORD_PHRASE.fullmatch(value) is None:
            return False
        tokens = [
            token
            for part in re.split(r"[-_]", value)
            if part
            for token in self._IDENTIFIER_TOKEN.findall(part)
        ]
        return self._tokens_are_words(tokens)

    def _is_selector_list_or_fragment(self, value: str) -> bool:
        """CSS selector list (``button,a,[role=link]``) or a selector cut by string concatenation
        (``link[rel="preload"][as="``, ``"][type="radio"]``)."""
        if "," in value:
            items = [item.strip() for item in value.split(",")]
            if (
                len(items) >= 2
                and all(item and self._SELECTOR_ITEM.fullmatch(item) is not None for item in items)
                and any("[" in item or item[0] in ".#" for item in items)
            ):
                return self._selector_reads_as_words(value)
        return (
            "[" in value
            and self._SELECTOR_FRAGMENT.fullmatch(value) is not None
            and self._selector_reads_as_words(value)
        )

    def _selector_reads_as_words(self, value: str) -> bool:
        """Tag, attribute, class and value names are words (``q8Lm[x7Rt=Vw2]`` is not)."""
        tokens = [
            token
            for run in self._ALPHABETIC_RUN.findall(value)
            for token in self._IDENTIFIER_TOKEN.findall(run)
        ]
        return self._tokens_are_words(tokens, min_word_length=3)

    def _is_namespaced_name(self, value: str) -> bool:
        """Colon-namespaced hook / event / plugin name such as ``i18n:plugin:ssg-detect``.

        Each segment is an identifier or word phrase (trailing empty segments left by concatenation
        are ignored) and all tokens together read as words, so numeronyms and technical digit tokens
        are accepted while other digits (``admin:hunter2``) and credential vocabulary are not.
        Colon-joined plain words without digits were already code fragments under SEC-08x.
        """
        if not 3 <= len(value) <= 256 or ":" not in value:
            return False
        segments = value.split(":")
        while segments and segments[-1] == "":
            segments.pop()
        if not 2 <= len(segments) <= 8 or not all(
            segment
            and (
                self._IDENTIFIER_SHAPE.fullmatch(segment) is not None
                or self._WORD_PHRASE.fullmatch(segment) is not None
            )
            for segment in segments
        ):
            return False
        tokens = [
            token
            for segment in segments
            for part in re.split(r"[-_]", segment)
            if part
            for token in self._IDENTIFIER_TOKEN.findall(part)
        ]
        return self._tokens_are_words(tokens)

    def _is_identifier_list(self, value: str) -> bool:
        """Comma-separated identifier / attribute list (``itemscope,allowfullscreen,readonly``),
        possibly with one empty end item left by concatenation (``,key,ref,ref_for``)."""
        if "," not in value or not 8 <= len(value) <= 4096:
            return False
        items = [item.strip() for item in value.split(",")]
        if items[0] == "":
            items = items[1:]
        if items and items[-1] == "":
            items = items[:-1]
        if len(items) < 3 or any(self._IDENTIFIER_SHAPE.fullmatch(item) is None for item in items):
            return False
        tokens = [token for item in items for token in self._IDENTIFIER_TOKEN.findall(item)]
        return self._tokens_are_words(tokens, min_word_length=3)

    def _is_generated_module_id(self, value: str) -> bool:
        """Bundler virtual-module id ``<words>_46<ext>_<8 hex>`` (``locale_index_46yml_351984a2``)."""
        match = self._GENERATED_MODULE_ID.fullmatch(value)
        if match is None:
            return False
        extension = match.group("extension")
        if (
            extension not in self._WEB_ASSET_EXTENSIONS
            and extension not in self._MODULE_SOURCE_EXTENSIONS
        ):
            return False
        tokens = [
            token
            for part in match.group("name").split("_")
            for token in self._IDENTIFIER_TOKEN.findall(part)
        ]
        return self._tokens_are_words(tokens)

    def _is_replacement_template(self, value: str) -> bool:
        """``$N`` replacement / HTML-entity template around a known shape (``$1javascript&#58;``)."""
        if "$" not in value and "&#" not in value:
            return False
        normalized = self._SYNTAX_PLACEHOLDER.sub("", value)
        decoded: list[str] = []
        position = 0
        for entity in self._HTML_NUMERIC_ENTITY.finditer(normalized):
            code_point = int(entity.group(1))
            if not 32 <= code_point < 127:
                return False
            decoded.append(normalized[position:entity.start()])
            decoded.append(chr(code_point))
            position = entity.end()
        decoded.append(normalized[position:])
        normalized = "".join(decoded)
        if not normalized or normalized == value or "$" in normalized or "&#" in normalized:
            return False
        return (
            self._URL_SCHEME_FRAGMENT.fullmatch(normalized) is not None
            or self._is_word_identifier(normalized)
            or self._is_word_phrase(normalized)
            or self._is_word_syntax_fragment(normalized)
        )

    def _is_word_syntax_fragment(self, value: str) -> bool:
        """Code or selector-engine fragment made of words, e.g. ``Pattern.compile(``,
        ``internal:has-text=$1``, ``locator($1).internal:attr=[$1=$2]`` or generated code with a
        quoted module / name argument (``require("ajv/dist/runtime/uri").default``, R1-12)."""
        if not 4 <= len(value) <= 256:
            return False
        stripped = self._QUOTED_NAME.sub(self._quoted_name_replacement, value)
        stripped = self._SYNTAX_PLACEHOLDER.sub("", stripped)
        if any(character not in self._SYNTAX_FRAGMENT_CHARACTERS for character in stripped):
            return False
        if not any(character in self._SYNTAX_PUNCTUATION for character in stripped):
            return False
        tokens = [
            token
            for run in self._ALPHABETIC_RUN.findall(stripped)
            for token in self._IDENTIFIER_TOKEN.findall(run)
        ]
        if sum(1 for token in tokens if len(token) >= 3) < 2:
            return False
        return self._tokens_are_words(tokens, min_word_length=3)

    def _quoted_name_replacement(self, match: re.Match[str]) -> str:
        """Collapse a quoted module path / name in a code fragment to one word (``name``); keep
        any other quoted text, whose characters then decide the fragment test."""
        name = match.group(1) if match.group(1) is not None else match.group(2)
        if (
            self._is_name_path(name)
            or self._is_word_or_asset_path(name)
            or self._is_word_identifier(name)
            or self._is_word_phrase(name)
        ):
            return "name"
        return match.group(0)

    @staticmethod
    def _is_character_alphabet(value: str) -> bool:
        """Case-insensitive charset lookup table such as ``0123456789ABCDEFabcdef``.

        Every character occurs once, every letter or digit sits in an ascending run of at least
        four code points, and one letter run appears in both cases (``A-F`` and ``a-f``). A run
        may skip one code point, for alphabets without look-alike characters
        (``...UVXYZabc...uvxyz`` without ``W``/``w``, R1-12). A single-case sequence such as
        ``0123456789abcdef`` is a classic hard-coded key/IV shape and stays reported unless its
        alphabet role is proven by usage (M01 safe roles).
        """
        if not 16 <= len(value) <= 256 or len(set(value)) != len(value):
            return False
        covered = 0
        upper_runs: set[str] = set()
        lower_runs: set[str] = set()
        index = 0
        while index < len(value):
            end = index + 1
            while (
                end < len(value)
                and value[end].isalnum()
                and value[end - 1].isalnum()
                and 1 <= ord(value[end]) - ord(value[end - 1]) <= 2
                and value[end].isdigit() == value[end - 1].isdigit()
                and value[end].isupper() == value[end - 1].isupper()
            ):
                end += 1
            run = value[index:end]
            if run[0].isalnum():
                if len(run) < 4:
                    return False
                covered += len(run)
                if run.isupper() and run.isalpha():
                    upper_runs.add(run.casefold())
                elif run.islower() and run.isalpha():
                    lower_runs.add(run)
            index = end
        return covered >= 16 and not upper_runs.isdisjoint(lower_runs)

    def _is_word_or_asset_path(self, value: str) -> bool:
        """Asset path with a web file extension, an OS path to an executable/script
        (``...\\WindowsPowerShell\\v1.0\\powershell.exe``, R1-12), or a path of lowercase word
        segments. Backslashes separate segments only in a path without forward slashes."""
        stripped = value[:-1] if value.endswith(("?", "#")) else value
        if "/" not in stripped and "\\" in stripped:
            stripped = stripped.replace("\\", "/")
        while stripped.startswith(("../", "./")):
            stripped = stripped[3:] if stripped.startswith("../") else stripped[2:]
        rooted = stripped.startswith("/")
        stripped = stripped.strip("/")
        if not stripped:
            return False
        segments = stripped.split("/")
        if any(self._PATH_SEGMENT.fullmatch(segment) is None for segment in segments):
            return False
        stem, dot, extension = segments[-1].rpartition(".")
        if dot and stem and extension.casefold() in self._WEB_ASSET_EXTENSIONS:
            return True
        if (
            dot
            and stem
            and len(segments) >= 2
            and extension.casefold() in self._EXECUTABLE_EXTENSIONS
        ):
            return True
        if len(segments) < 2 and not rooted:
            return False
        if any(self._WORD_PATH_SEGMENT.fullmatch(segment) is None for segment in segments):
            return False
        words = [word for segment in segments for word in re.split(r"[-_]", segment)]
        return all(
            word.isdigit()
            or (word.isalpha() and (len(word) == 1 or self._is_pronounceable_word(word)))
            for word in words
        ) and any(word.isalpha() and len(word) >= 3 for word in words)

    _FUNCTION_NODE_TYPES = frozenset(
        {"FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"}
    )
    _AST_SKIPPED_KEYS = frozenset({"loc", "range", "raw", "start", "end"})

    @staticmethod
    def _static_string_node(node: object, *, depth: int = 0) -> dict[str, Any] | None:
        """Return the literal node of a statically known string value, or None.

        Accepts a string Literal, a substitution-free template (its single quasi), and the fallback
        operand of ``x || "..."`` / ``x ?? "..."`` (configuration defaults such as
        ``process.env.KEY || "..."``).
        """
        if type(node) is not dict or depth > 2:
            return None
        kind = node.get("type")
        if kind == "Literal" and isinstance(node.get("value"), str):
            return node
        if kind == "TemplateLiteral" and not node.get("expressions"):
            quasis = node.get("quasis")
            if type(quasis) is list and len(quasis) == 1 and type(quasis[0]) is dict:
                cooked = (quasis[0].get("value") or {}).get("cooked")
                return quasis[0] if isinstance(cooked, str) else None
            return None
        if kind == "LogicalExpression" and node.get("operator") in {"||", "??"}:
            return SecretDetector._static_string_node(node.get("right"), depth=depth + 1)
        return None

    @staticmethod
    def _string_node_value(node: dict[str, Any]) -> str | None:
        if node.get("type") == "TemplateElement":
            cooked = (node.get("value") or {}).get("cooked")
            return cooked if isinstance(cooked, str) else None
        value = node.get("value")
        return value if isinstance(value, str) else None

    @staticmethod
    def _node_literal_key(node: dict[str, Any], value: str) -> tuple[int, int, str] | None:
        start = (node.get("loc") or {}).get("start")
        if type(start) is not dict:
            return None
        line, column = start.get("line"), start.get("column")
        if type(line) is not int or type(column) is not int:
            return None
        return line, column, value

    @staticmethod
    def _slot_binding(node: dict[str, Any]) -> tuple[str, object] | None:
        """Return ``(name, value_node)`` for a property/declarator/assignment slot."""
        kind = node.get("type")
        target: object = None
        value: object = None
        computed = False
        if kind == "Property" and node.get("kind", "init") == "init":
            target, value, computed = node.get("key"), node.get("value"), bool(node.get("computed"))
        elif kind == "VariableDeclarator":
            target, value = node.get("id"), node.get("init")
        elif kind == "AssignmentExpression" and node.get("operator") == "=":
            target, value = node.get("left"), node.get("right")
            if type(target) is dict and target.get("type") == "MemberExpression":
                computed, target = bool(target.get("computed")), target.get("property")
        if type(target) is not dict:
            return None
        if target.get("type") == "Identifier" and not computed:
            name = target.get("name")
        elif target.get("type") == "Literal":
            name = target.get("value")
        else:
            return None
        return (name, value) if isinstance(name, str) and name else None

    @classmethod
    def _pattern_binds_name(cls, pattern: object, name: str, *, depth: int = 0) -> bool:
        if type(pattern) is not dict or depth > 32:
            return depth > 32
        kind = pattern.get("type")
        if kind == "Identifier":
            return pattern.get("name") == name
        if kind == "AssignmentPattern":
            return cls._pattern_binds_name(pattern.get("left"), name, depth=depth + 1)
        if kind == "RestElement":
            return cls._pattern_binds_name(pattern.get("argument"), name, depth=depth + 1)
        if kind == "ArrayPattern":
            return any(
                cls._pattern_binds_name(element, name, depth=depth + 1)
                for element in pattern.get("elements") or ()
            )
        if kind == "ObjectPattern":
            for prop in pattern.get("properties") or ():
                if type(prop) is not dict:
                    continue
                target = prop.get("argument") if prop.get("type") == "RestElement" else prop.get("value")
                if cls._pattern_binds_name(target, name, depth=depth + 1):
                    return True
        return False

    _GLOBAL_OBJECT_NAMES = frozenset({"window", "self", "globalThis", "global"})
    _PROPERTY_WRITE_METHODS = frozenset(
        {"assign", "defineProperties", "defineProperty", "deleteProperty", "set", "setPrototypeOf"}
    )

    @staticmethod
    def _member_property_name(member: dict[str, Any]) -> str | None:
        """Static property name of a member expression, or None when computed/dynamic."""
        prop = member.get("property")
        if type(prop) is not dict:
            return None
        if not member.get("computed") and prop.get("type") == "Identifier":
            name = prop.get("name")
            return name if isinstance(name, str) else None
        if prop.get("type") == "Literal" and isinstance(prop.get("value"), str):
            return str(prop["value"])
        return None

    @classmethod
    def _is_global_object_expression(cls, node: object) -> bool:
        """``window``/``self``/``globalThis``/``global`` or ``Function("return this")()``."""
        if type(node) is not dict:
            return False
        if node.get("type") == "Identifier":
            return node.get("name") in cls._GLOBAL_OBJECT_NAMES
        if node.get("type") == "CallExpression":
            callee = node.get("callee")
            if type(callee) is dict and callee.get("type") == "CallExpression":
                callee = callee.get("callee")
            return (
                type(callee) is dict
                and callee.get("type") == "Identifier"
                and callee.get("name") in {"Function", "eval"}
            )
        return False

    @classmethod
    def _node_may_rebind_global(cls, node: dict[str, Any], name: str) -> bool:
        """In-file evidence that ``name`` (a decoder global) may be shadowed or replaced.

        Covers lexical bindings, writes to the binding or to any ``.name`` property, writes on the
        decoder object itself (``Buffer.from = ...``), ``delete``, reflective property definition,
        ``with`` and direct ``eval``. Computed writes on global objects are handled by the caller.
        """
        kind = node.get("type")
        if kind == "WithStatement":
            return True
        if kind == "VariableDeclarator":
            return cls._pattern_binds_name(node.get("id"), name)
        if kind in cls._FUNCTION_NODE_TYPES or kind in {"ClassDeclaration", "ClassExpression"}:
            identifier = node.get("id")
            if type(identifier) is dict and identifier.get("name") == name:
                return True
            return any(cls._pattern_binds_name(param, name) for param in node.get("params") or ())
        if kind == "CatchClause":
            return cls._pattern_binds_name(node.get("param"), name)
        if kind in {"ImportSpecifier", "ImportDefaultSpecifier", "ImportNamespaceSpecifier"}:
            local = node.get("local")
            return type(local) is dict and local.get("name") == name
        if kind in {"AssignmentExpression", "UpdateExpression", "UnaryExpression"}:
            if kind == "UnaryExpression" and node.get("operator") != "delete":
                return False
            target = node.get("left") if kind == "AssignmentExpression" else node.get("argument")
            if type(target) is not dict:
                return False
            if target.get("type") == "MemberExpression":
                receiver = target.get("object")
                return (
                    type(receiver) is dict and receiver.get("name") == name
                ) or cls._member_property_name(target) == name
            return cls._pattern_binds_name(target, name)
        if kind in {"ForInStatement", "ForOfStatement"}:
            left = node.get("left")
            return type(left) is dict and cls._pattern_binds_name(left, name)
        if kind != "CallExpression":
            return False
        callee = node.get("callee")
        if type(callee) is dict and callee.get("type") == "Identifier" and callee.get("name") == "eval":
            return True
        arguments = node.get("arguments")
        if (
            type(callee) is not dict
            or callee.get("type") != "MemberExpression"
            or type(callee.get("object")) is not dict
            or callee["object"].get("name") not in {"Object", "Reflect"}
            or cls._member_property_name(callee) not in cls._PROPERTY_WRITE_METHODS
            or type(arguments) is not list
            or not arguments
        ):
            return False
        first = arguments[0]
        if type(first) is dict and first.get("type") == "Identifier" and first.get("name") == name:
            return True
        if len(arguments) > 1 and type(arguments[1]) is dict:
            second = arguments[1]
            if second.get("type") == "Literal" and second.get("value") == name:
                return True
            if second.get("type") == "ObjectExpression":
                for prop in second.get("properties") or ():
                    if type(prop) is not dict or prop.get("type") != "Property":
                        continue
                    key = prop.get("key")
                    if type(key) is dict and name in {key.get("name"), key.get("value")}:
                        return True
        return False

    @classmethod
    def _computed_global_write_target(cls, node: dict[str, Any]) -> str | None:
        """Identifier whose properties an in-file write may set without a static key."""
        kind = node.get("type")
        target: object = None
        if kind == "AssignmentExpression":
            target = node.get("left")
        elif kind == "UpdateExpression" or (
            kind == "UnaryExpression" and node.get("operator") == "delete"
        ):
            target = node.get("argument")
        if type(target) is dict and target.get("type") == "MemberExpression":
            receiver = target.get("object")
            if (
                cls._member_property_name(target) is None
                and type(receiver) is dict
                and receiver.get("type") == "Identifier"
                and isinstance(receiver.get("name"), str)
            ):
                return str(receiver["name"])
            return None
        if kind != "CallExpression":
            return None
        callee = node.get("callee")
        arguments = node.get("arguments")
        if (
            type(callee) is not dict
            or callee.get("type") != "MemberExpression"
            or type(callee.get("object")) is not dict
            or callee["object"].get("name") not in {"Object", "Reflect"}
            or cls._member_property_name(callee) not in cls._PROPERTY_WRITE_METHODS
            or type(arguments) is not list
            or not arguments
            or type(arguments[0]) is not dict
            or arguments[0].get("type") != "Identifier"
        ):
            return None
        second = arguments[1] if len(arguments) > 1 else None
        static_key = type(second) is dict and (
            (second.get("type") == "Literal" and isinstance(second.get("value"), str))
            or (
                second.get("type") == "ObjectExpression"
                and all(
                    type(prop) is dict
                    and prop.get("type") == "Property"
                    and not prop.get("computed")
                    for prop in second.get("properties") or ()
                )
            )
        )
        return None if static_key else str(arguments[0].get("name"))

    _BUFFER_MODULES = frozenset({"buffer", "buffer/", "node:buffer"})

    @classmethod
    def _is_buffer_module_binding(cls, node: dict[str, Any]) -> bool:
        """``import {Buffer} from "buffer"`` / ``const {Buffer} = require("buffer")`` bind the
        standard Buffer implementation, which decodes base64 identically."""
        kind = node.get("type")
        if kind == "ImportDeclaration":
            source = node.get("source")
            return type(source) is dict and source.get("value") in cls._BUFFER_MODULES
        if kind != "VariableDeclarator":
            return False
        init = node.get("init")
        if type(init) is dict and init.get("type") == "MemberExpression" and not init.get("computed"):
            prop = init.get("property")
            if type(prop) is not dict or prop.get("name") != "Buffer":
                return False
            init = init.get("object")
        if type(init) is not dict or init.get("type") != "CallExpression":
            return False
        callee, arguments = init.get("callee"), init.get("arguments")
        return (
            type(callee) is dict
            and callee.get("type") == "Identifier"
            and callee.get("name") == "require"
            and type(arguments) is list
            and len(arguments) == 1
            and type(arguments[0]) is dict
            and arguments[0].get("value") in cls._BUFFER_MODULES
        )

    def _secret_ast_facts(
        self,
        root: object,
        *,
        want_aws: bool,
        decoder_globals: frozenset[str],
        context: AnalysisContext,
        want_slot_alternatives: bool = False,
    ) -> _SecretAstFacts:
        """One bounded, iterative AST pass collecting typing/admission facts (SEC-03, SEC-06).

        Exhaustion never removes a candidate: AWS typing, assumed-decoder admission and slot
        alternatives (R3-07) are simply not applied and every value still reaches the existing
        entropy/provider lanes, so the recorded event carries ``coverage_preserved`` (00_WORKPLAN
        2.2).
        """
        if type(root) is not dict or not (want_aws or decoder_globals or want_slot_alternatives):
            return _SecretAstFacts(
                aws_secret_slots={}, buffer_calls=(), rebound_globals=frozenset(), complete=True,
            )
        # A provider-neutral secret slot is paired only with an AWS key ID bound in the same
        # object literal or the same variable declaration (R1-17): a lexically enclosing scope is
        # not evidence, because a bundle's module (factory) scope contains unrelated configuration.
        # An access-key-ID slot of the same object may reference the ID through a variable that is
        # declared with it (``const k = "AKIA..."; ({accessKey: k, secretKey: "..."})``).
        slot_candidates: list[tuple[tuple[int, int, str], str, bool, int | None]] = []
        key_groups: set[int] = set()
        key_id_names: set[str] = set()
        key_id_references: list[tuple[int, str]] = []
        buffer_calls: list[tuple[str, str, int, int, int, int]] = []
        slot_alternatives: dict[tuple[int, int, str], tuple[str, str]] = {}
        rebound: set[str] = set()
        computed_write_targets: set[str] = set()
        global_aliases: set[str] = set(self._GLOBAL_OBJECT_NAMES)
        want_buffer = "Buffer" in decoder_globals
        stack: list[tuple[object, int | None]] = [(root, None)]
        seen: set[int] = set()
        work = 0
        while stack:
            node, group_id = stack.pop()
            work += 1
            if work > self._MAX_SECRET_AST_FACT_WORK:
                self._record_incomplete(
                    context,
                    phase="secret_ast_facts",
                    reason="secret_ast_fact_work_cap",
                    limit=self._MAX_SECRET_AST_FACT_WORK,
                    coverage_preserved=True,
                )
                return _SecretAstFacts(
                    aws_secret_slots={},
                    buffer_calls=(),
                    rebound_globals=decoder_globals,
                    complete=False,
                )
            if type(node) is list:
                stack.extend((child, None) for child in node)
                continue
            if type(node) is not dict or id(node) in seen:
                continue
            seen.add(id(node))
            kind = node.get("type")
            if want_slot_alternatives and kind in self._SLOT_BINDING_KINDS:
                self._collect_slot_alternatives(node, slot_alternatives)
            if want_aws:
                binding = self._slot_binding(node)
                if binding is not None:
                    name, value_node = binding
                    string_node = self._static_string_node(value_node)
                    string_value = (
                        self._string_node_value(string_node) if string_node is not None else None
                    )
                    if (
                        string_value is None
                        and group_id is not None
                        and kind == "Property"
                        and type(value_node) is dict
                        and value_node.get("type") == "Identifier"
                        and isinstance(value_node.get("name"), str)
                        and "".join(self._semantic_words(name)) in self._AWS_KEY_ID_SLOT_NAMES
                    ):
                        key_id_references.append((group_id, str(value_node["name"])))
                    if string_value is not None and string_node is not None:
                        if self._AWS_ACCESS_KEY_ID.fullmatch(string_value) is not None:
                            if group_id is not None:
                                key_groups.add(group_id)
                            if kind == "VariableDeclarator":
                                key_id_names.add(name)
                        elif self._AWS_SECRET_ACCESS_KEY_VALUE.fullmatch(string_value) is not None:
                            compact = "".join(self._semantic_words(name))
                            strict = compact in self._AWS_SECRET_SLOT_NAMES
                            if strict or compact in self._PAIRED_AWS_SECRET_SLOT_NAMES:
                                literal_key = self._node_literal_key(string_node, string_value)
                                if literal_key is not None:
                                    slot_candidates.append((literal_key, name, strict, group_id))
            if decoder_globals:
                buffer_module_binding = self._is_buffer_module_binding(node)
                for global_name in decoder_globals - rebound:
                    if global_name == "Buffer" and buffer_module_binding:
                        continue
                    if self._node_may_rebind_global(node, global_name):
                        rebound.add(global_name)
                write_target = self._computed_global_write_target(node)
                if write_target is not None:
                    computed_write_targets.add(write_target)
                alias_target: object = None
                alias_value: object = None
                if kind == "VariableDeclarator":
                    alias_target, alias_value = node.get("id"), node.get("init")
                elif kind == "AssignmentExpression" and node.get("operator") == "=":
                    alias_target, alias_value = node.get("left"), node.get("right")
                if (
                    type(alias_target) is dict
                    and alias_target.get("type") == "Identifier"
                    and isinstance(alias_target.get("name"), str)
                    and self._is_global_object_expression(alias_value)
                ):
                    global_aliases.add(str(alias_target["name"]))
                if want_buffer and kind == "CallExpression":
                    call = self._buffer_from_call(node)
                    if call is not None:
                        buffer_calls.append(call)
                if kind == "ImportDeclaration" and buffer_module_binding:
                    continue  # its specifiers bind the standard Buffer implementation
            if kind == "ObjectExpression":
                stack.extend((child, id(node)) for child in node.get("properties") or ())
                continue
            if kind == "VariableDeclaration":
                stack.extend((child, id(node)) for child in node.get("declarations") or ())
                continue
            for key, child in node.items():
                if key not in self._AST_SKIPPED_KEYS and type(child) in (dict, list):
                    stack.append((child, None))

        if computed_write_targets & global_aliases:
            # A dynamic-key write on a global object may replace any decoder global (P2).
            rebound.update(decoder_globals)
        key_groups.update(
            group for group, referenced in key_id_references if referenced in key_id_names
        )
        aws_slots: dict[tuple[int, int, str], _AwsSecretSlot] = {}
        for literal_key, name, strict, group_id in slot_candidates:
            paired = group_id is not None and group_id in key_groups
            if strict or paired:
                aws_slots.setdefault(literal_key, _AwsSecretSlot(slot_name=name, paired=paired))
        return _SecretAstFacts(
            aws_secret_slots=aws_slots,
            buffer_calls=tuple(buffer_calls),
            rebound_globals=frozenset(rebound),
            complete=True,
            slot_alternatives=slot_alternatives,
        )

    @staticmethod
    def _buffer_from_call(node: dict[str, Any]) -> tuple[str, str, int, int, int, int] | None:
        """``Buffer.from(<string literal>, "base64"|"base64url")`` with exact literal ranges."""
        callee = node.get("callee")
        arguments = node.get("arguments")
        if (
            type(callee) is not dict
            or callee.get("type") != "MemberExpression"
            or callee.get("computed")
            or callee.get("optional")
            or node.get("optional")
            or type(arguments) is not list
            or len(arguments) != 2
        ):
            return None
        receiver, prop = callee.get("object"), callee.get("property")
        if (
            type(receiver) is not dict
            or receiver.get("type") != "Identifier"
            or receiver.get("name") != "Buffer"
            or type(prop) is not dict
            or prop.get("name") != "from"
        ):
            return None
        encoded, encoding = arguments
        if (
            type(encoded) is not dict
            or encoded.get("type") != "Literal"
            or not isinstance(encoded.get("value"), str)
            or type(encoding) is not dict
            or encoding.get("type") != "Literal"
            or encoding.get("value") not in {"base64", "base64url"}
        ):
            return None
        start = (encoded.get("loc") or {}).get("start")
        node_range = encoded.get("range")
        if (
            type(start) is not dict
            or type(start.get("line")) is not int
            or type(start.get("column")) is not int
            or type(node_range) is not list
            or len(node_range) != 2
            or not all(type(offset) is int for offset in node_range)
        ):
            return None
        return (
            encoded["value"],
            encoding["value"],
            start["line"],
            start["column"],
            node_range[0],
            node_range[1],
        )

    def _is_aws_secret_access_key_value(self, value: str, *, slot_name: str) -> bool:
        """40 random base64 characters; a hex digest (SHA-1, commit id) or an alphabet run is not
        an AWS secret access key whatever the slot is called (R1-17)."""
        return (
            self._AWS_SECRET_ACCESS_KEY_VALUE.fullmatch(value) is not None
            and self._HEX_DIGEST.fullmatch(value) is None
            and self._calculate_char_class_diversity(value) >= 2
            and not self._has_repetitive_pattern(value)
            and not self._has_sequential_run(value)
            and not self._is_excluded(value, property_name=slot_name)
        )

    @classmethod
    def _has_sequential_run(cls, value: str) -> bool:
        """A run of consecutive ascending or descending code points (``abcdef``, ``987654``).

        In 40 random base64 characters such a run of six occurs with probability ~1e-7.
        """
        ascending = descending = 1
        for previous, current in zip(value, value[1:], strict=False):
            step = ord(current) - ord(previous)
            ascending = ascending + 1 if step == 1 else 1
            descending = descending + 1 if step == -1 else 1
            if ascending >= cls._SEQUENTIAL_RUN_LENGTH or descending >= cls._SEQUENTIAL_RUN_LENGTH:
                return True
        return False

    def _aws_secret_slot_result(
        self,
        candidate: _SecretStringCandidate,
        slot: _AwsSecretSlot,
        *,
        file_hash: str,
    ) -> RuleResult:
        """Typed AWS secret access key in an AWS credential slot (SEC-03)."""
        value = candidate.value
        metadata: dict[str, object] = {
            "matched_text": value,
            "match_uses_capture_group": False,
            "matched_pattern_type": "aws_secret_key",
            "contextual_type_override": None,
            "static_composed": candidate.composed,
            "resolved_match_start": 0,
            "resolved_match_end": len(value),
            "credential_slot": slot.slot_name,
            "aws_credential_pairing": "paired" if slot.paired else "unpaired",
        }
        metadata.update(
            self._decoded_source_metadata(
                candidate,
                value_start=0,
                value_end=len(value),
                file_hash=file_hash,
            )
        )
        pairing = (
            "paired with an AWS access key ID in the same object literal or declaration"
            if slot.paired
            else "no AWS access key ID in the same object literal or declaration"
        )
        return self._apply_documentation_example(
            RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.CRITICAL if slot.paired else Severity.HIGH,
                confidence=Confidence.HIGH,
                title="Hardcoded Aws Secret Key",
                description=(
                    f"Found hardcoded AWS secret access key in slot {slot.slot_name!r} ({pairing})"
                ),
                extracted_value=value,
                value_type="aws_secret_key",
                line=candidate.line,
                column=candidate.column,
                ast_node_type=candidate.ast_node_type,
                tags=["secret", "aws_secret_key"],
                metadata=metadata,
            ),
            credential_value=value,
        )

    @staticmethod
    def _literal_provenance_is_usable(
        literal: StringLiteral,
        *,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        source_offsets_are_utf16: bool,
    ) -> bool:
        return bool(
            literal.decoded_source_provenance_version == 1
            and literal.source_coordinate_space == "unicode_code_point"
            and literal.source_file_hash == ir.file_hash
            and not source_offsets_are_utf16
            and context.file_hash == ir.file_hash
            and SecretDetector._literal_source_matches(literal, context.source_content)
        )

    def _is_direct_literal_atob_call(
        self,
        source: str,
        coordinates: _SourceCoordinates,
        candidate: StaticAtobCandidate,
    ) -> bool:
        """The encoded literal is the direct argument of ``atob``/``window|self|globalThis.atob``."""
        offsets = (
            candidate.expression_range[0],
            candidate.source_start,
            candidate.source_end,
            candidate.expression_range[1],
        )
        indices = [coordinates.to_index(offset) for offset in offsets]
        if any(index is None for index in indices):
            return False
        call_start, literal_start, literal_end, call_end = (
            index for index in indices if index is not None
        )
        if not (0 <= call_start <= literal_start < literal_end <= call_end <= len(source)):
            return False
        return (
            self._ATOB_DIRECT_CALL_PREFIX.fullmatch(source, call_start, literal_start) is not None
            and self._CALL_ARGUMENT_SUFFIX.fullmatch(source, literal_end, call_end) is not None
        )

    def _decode_buffer_base64(self, encoded: str, encoding: str) -> str | None:
        """Strict Node ``Buffer.from(value, "base64"|"base64url")`` decoding to printable ASCII."""
        if not encoded or len(encoded) > self._MAX_TRANSFORMED_DECODED_LENGTH * 2:
            return None
        text = encoded.rstrip("=")
        if encoding == "base64url":
            text = text.replace("-", "+").replace("_", "/")
        if not text or len(text) % 4 == 1 or any(
            character not in _BASE64_ALPHABET for character in text
        ):
            return None
        try:
            raw = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
        except (binascii.Error, ValueError):
            return None
        if not raw or any(byte < 0x20 or byte > 0x7E for byte in raw):
            return None
        return raw.decode("ascii")

    def _assumed_decoder_results(
        self,
        ir: IntermediateRepresentation,
        context: AnalysisContext,
        *,
        static_analysis: PublicStaticAnalysis,
        source_view: SourceBoundIRView,
        qualified_projections: tuple[object, ...],
        ast_facts: _SecretAstFacts,
        emitted_occurrences: set[tuple[str, int, int]],
    ) -> Iterator[tuple[RuleResult, tuple[str, frozenset[tuple[int, int, str]]]]]:
        """Typed provider credentials decoded from direct-literal decoder calls (SEC-06).

        Policy 00_WORKPLAN 2.1 P3: the static atob analysis already rejects (blocks) calls whose
        decoder may be replaced or shadowed *in this file*; its effect-uncertain candidates carry only
        external uncertainty (unknown callers/callees). Those are reported only when the decoded value
        is a self-identifying provider credential, at MEDIUM confidence, with the documented
        environment assumption. ``Buffer.from`` is admitted only when the file never binds, writes or
        redefines ``Buffer``. The finding subject stays the encoded literal (decoded plaintext is
        never emitted; only lengths/hashes/spans, as for qualified atob results).
        """
        source = context.source_content or ""
        if not source:
            return
        lanes: list[
            tuple[
                str,
                str,
                str,
                frozenset[tuple[int, int, str]],
                int,
                int,
                int | None,
                int | None,
                tuple[DecodedSourceSpan, ...] | None,
                str | None,
            ]
        ] = []
        degraded = tuple(
            candidate
            for candidate in static_analysis._degraded_atob_candidates
            if type(candidate) is StaticAtobCandidate
            and not candidate.composed
            and len(candidate.literal_keys) == 1
        ) if ast_facts.complete and "atob" not in ast_facts.rebound_globals else ()
        if degraded:
            coordinates = _SourceCoordinates(
                source,
                utf16=static_analysis.source_offsets_are_utf16,
            )
            qualified = {
                (projection.encoded_value, projection.literal_keys, projection.expression_range)
                for projection in qualified_projections
                if type(projection) is StaticAtobCandidate
            }
            blocked = frozenset(static_analysis.blocked_atob_expression_ranges)
            for candidate in degraded:
                if (
                    candidate.expression_range in blocked
                    or (candidate.encoded_value, candidate.literal_keys, candidate.expression_range)
                    in qualified
                    or len(candidate.decoded_value) > self._MAX_TRANSFORMED_DECODED_LENGTH
                    or not self._is_direct_literal_atob_call(source, coordinates, candidate)
                ):
                    continue
                lanes.append(
                    (
                        "atob",
                        candidate.encoded_value,
                        candidate.decoded_value,
                        candidate.literal_keys,
                        candidate.line,
                        candidate.column,
                        candidate.source_start,
                        candidate.source_end,
                        candidate.decoded_source_spans,
                        candidate.source_file_hash,
                    )
                )
        if (
            ast_facts.buffer_calls
            and ast_facts.complete
            and "Buffer" not in ast_facts.rebound_globals
        ):
            literals_by_key = {
                (literal.line, literal.column, literal.value): literal
                for literal in source_view.direct_string_literals
            }
            for encoded, encoding, line, column, start, end in ast_facts.buffer_calls:
                decoded = self._decode_buffer_base64(encoded, encoding)
                if decoded is None:
                    continue
                literal_key = (line, column, encoded)
                literal = literals_by_key.get(literal_key)
                usable = literal is not None and self._literal_provenance_is_usable(
                    literal,
                    ir=ir,
                    context=context,
                    source_offsets_are_utf16=static_analysis.source_offsets_are_utf16,
                )
                lanes.append(
                    (
                        "buffer_base64",
                        encoded,
                        decoded,
                        frozenset({literal_key}),
                        line,
                        column,
                        start,
                        end,
                        literal.decoded_source_spans if usable and literal is not None else None,
                        ir.file_hash if usable else None,
                    )
                )

        seen: set[tuple[str, str, frozenset[tuple[int, int, str]]]] = set()
        for (
            transform,
            encoded,
            decoded,
            literal_keys,
            line,
            column,
            source_start,
            source_end,
            decoded_spans,
            source_file_hash,
        ) in lanes:
            lane_key = (transform, encoded, literal_keys)
            occurrence = (encoded, line, column)
            if lane_key in seen or occurrence in emitted_occurrences:
                continue
            seen.add(lane_key)
            providers = tuple(self._provider_candidates(decoded, context=context))
            if not providers:
                continue
            encoded_candidate = _SecretStringCandidate(
                value=encoded,
                line=line,
                column=column,
                ast_node_type="CallExpression",
                composed=False,
                public_matches=(),
                source_start=source_start,
                source_end=source_end,
                decoded_source_spans=decoded_spans,
                source_file_hash=source_file_hash,
                literal_keys=literal_keys,
            )
            transform_tag = (
                "static-transform-atob" if transform == "atob" else "static-transform-base64"
            )
            for provider in providers:
                effective_type = provider.value_type
                effective_severity = provider.severity
                override = self._session_context_override(
                    secret_type=provider.value_type,
                    literal_line=line,
                    source_content=source,
                )
                if override:
                    effective_type = override["value_type"]
                    effective_severity = override["severity"]
                metadata: dict[str, object] = {
                    "matched_text": encoded,
                    "match_uses_capture_group": provider.uses_capture_group,
                    "matched_pattern_type": provider.value_type,
                    "contextual_type_override": (
                        effective_type if effective_type != provider.value_type else None
                    ),
                    "static_composed": False,
                    "resolved_match_start": 0,
                    "resolved_match_end": len(encoded),
                    "static_transform": transform,
                    # The credential as it reads once decoded. `extracted_value` stays
                    # the encoded literal because it anchors this finding's identity
                    # and its source provenance; this field is what an operator reads.
                    "decoded_credential": provider.value,
                    "static_transform_authority": "assumed",
                    "provenance_assumptions": ["external_code_preserves_decoder_globals"],
                    "decoded_value_length": len(decoded),
                    "decoded_value_sha256": hashlib.sha256(decoded.encode("latin-1")).hexdigest(),
                    "decoded_match_length": len(provider.value),
                    "decoded_match_sha256": hashlib.sha256(
                        provider.value.encode("latin-1")
                    ).hexdigest(),
                    "transformed_match_start": provider.start,
                    "transformed_match_end": provider.end,
                }
                metadata.update(
                    self._decoded_source_metadata(
                        encoded_candidate,
                        value_start=0,
                        value_end=len(encoded),
                        file_hash=ir.file_hash,
                    )
                )
                result = RuleResult(
                    rule_id=self.id,
                    category=self.category,
                    severity=effective_severity,
                    confidence=Confidence.MEDIUM,
                    title=f"Hardcoded {effective_type.replace('_', ' ').title()}",
                    description=(
                        f"Found hardcoded {effective_type} in a statically decoded literal "
                        "(decoder assumed to be the unmodified built-in)"
                    ),
                    extracted_value=encoded,
                    value_type=effective_type,
                    line=line,
                    column=column,
                    ast_node_type="CallExpression",
                    tags=[
                        "secret",
                        effective_type,
                        "encoded-source",
                        transform_tag,
                        "static-transform-authority-assumed",
                        "provenance-assumed",
                    ],
                    metadata=metadata,
                )
                yield (
                    self._apply_provider_demotions(result, credential_value=provider.value),
                    (encoded, literal_keys),
                )
            emitted_occurrences.add(occurrence)

    def _is_css_function(self, value: str) -> bool:
        """CSS function syntax such as ``var(--vscode-list-warningForeground)``."""
        open_index = value.find("(")
        if open_index <= 0 or not value.endswith(")"):
            return False
        if value[:open_index].casefold() not in self._CSS_FUNCTION_NAMES:
            return False
        depth = 0
        for character in value[open_index:]:
            if character not in self._CSS_FUNCTION_BODY_CHARACTERS:
                return False
            if character == "(":
                depth += 1
            elif character == ")":
                depth -= 1
                if depth < 0:
                    return False
        return depth == 0

    @staticmethod
    def _decoded_source_metadata(
        candidate: _SecretStringCandidate,
        *,
        value_start: int,
        value_end: int,
        file_hash: str,
    ) -> dict[str, object]:
        metadata: dict[str, object] = {}
        if (
            candidate.source_start is not None
            and candidate.source_end is not None
            and candidate.source_end > candidate.source_start
        ):
            metadata["source_start"] = candidate.source_start
            metadata["source_end"] = candidate.source_end
        provenance = decoded_source_provenance_payload(
            source_spans=candidate.decoded_source_spans,
            value_start=value_start,
            value_end=value_end,
            file_hash=(
                candidate.source_file_hash if candidate.source_file_hash == file_hash else None
            ),
        )
        if provenance is not None:
            metadata["decoded_source_provenance"] = provenance
        return metadata

    @staticmethod
    def _literal_source_matches(literal: StringLiteral, source_content: str) -> bool:
        if (
            literal.raw is None
            or literal.source_start is None
            or literal.source_end is None
            or literal.source_end > len(source_content)
        ):
            return False
        if literal.context == "TemplateLiteral":
            body_start = literal.source_start + 1
            body_end = body_start + len(literal.raw)
            return (
                body_end <= literal.source_end
                and source_content[body_start:body_end] == literal.raw
            )
        return source_content[literal.source_start : literal.source_end] == literal.raw

    def _provider_candidates(
        self,
        value: str,
        *,
        context: AnalysisContext | None = None,
    ) -> Iterator[_ProviderCandidate]:
        candidates: list[_ProviderCandidate] = []
        for pattern, secret_type, severity, required in self._COMPILED_SECRET_PATTERNS:
            if required is not None and required not in value:
                continue
            for match in pattern.finditer(value):
                if len(candidates) >= self._MAX_PROVIDER_CANDIDATES:
                    self._record_incomplete(
                        context,
                        phase="provider_match",
                        reason="provider_candidate_cap",
                        limit=self._MAX_PROVIDER_CANDIDATES,
                    )
                    yield from self._merge_connection_string_candidates(value, candidates)
                    return
                capture_index = (
                    1 if match.lastindex is not None and match.group(1) is not None else 0
                )
                start, end = match.span(capture_index)
                candidates.append(
                    _ProviderCandidate(
                        start=start,
                        end=end,
                        value=match.group(capture_index),
                        matched_text=match.group(0),
                        value_type=secret_type,
                        severity=severity,
                        uses_capture_group=capture_index != 0,
                    )
                )
        yield from self._merge_connection_string_candidates(value, candidates)

    @classmethod
    def _merge_connection_string_candidates(
        cls,
        value: str,
        candidates: list[_ProviderCandidate],
    ) -> tuple[_ProviderCandidate, ...]:
        """Report one connection-string credential per URL occurrence (SEC-07).

        The scheme-specific patterns stop the authority at the first ``/`` while the generic
        ``database_url`` pattern keeps the complete URL. Both describe the same credential when they
        start at the same scheme offset, so the specific type is kept and widened to the complete
        URL; a ``database_url`` without a specific sibling (amqp/rabbitmq) stays unchanged.
        """
        generic_ends = {
            candidate.start: candidate.end
            for candidate in candidates
            if candidate.value_type == "database_url" and not candidate.uses_capture_group
        }
        if not generic_ends:
            return tuple(candidates)
        specific_starts = {
            candidate.start
            for candidate in candidates
            if candidate.value_type in cls._CONNECTION_STRING_TYPES
            and not candidate.uses_capture_group
            and candidate.start in generic_ends
        }
        if not specific_starts:
            return tuple(candidates)
        merged: list[_ProviderCandidate] = []
        for candidate in candidates:
            if candidate.value_type == "database_url" and candidate.start in specific_starts:
                continue
            if (
                candidate.value_type in cls._CONNECTION_STRING_TYPES
                and not candidate.uses_capture_group
                and candidate.start in specific_starts
                and generic_ends[candidate.start] > candidate.end
            ):
                end = generic_ends[candidate.start]
                candidate = _ProviderCandidate(
                    start=candidate.start,
                    end=end,
                    value=value[candidate.start:end],
                    matched_text=value[candidate.start:end],
                    value_type=candidate.value_type,
                    severity=candidate.severity,
                    uses_capture_group=False,
                )
            merged.append(candidate)
        return tuple(merged)

    def _secret_residuals(
        self,
        value: str,
        spans: list[tuple[int, int]],
        context: AnalysisContext,
    ) -> tuple[tuple[str, int], ...]:
        return residuals_after_spans(
            value,
            spans,
            minimum_length=8,
            maximum_count=self._MAX_RESIDUAL_CANDIDATES,
            on_limit=lambda: self._record_incomplete(
                context,
                phase="residual_partition",
                reason="residual_candidate_cap",
                limit=self._MAX_RESIDUAL_CANDIDATES,
            ),
        )

    def _credential_query_value_spans(
        self,
        value: str,
        *,
        context: AnalysisContext,
    ) -> tuple[tuple[int, int], ...]:
        """Return bounded, complete values for shared-classifier credential query fields."""
        query_marker = value.find("?")
        if query_marker < 0:
            return ()

        query_start = query_marker + 1
        scan_end = min(len(value), query_start + self._MAX_QUERY_SCAN_CHARACTERS)
        query_end = scan_end
        query_complete = scan_end == len(value)
        for index in range(query_start, scan_end):
            character = value[index]
            if character == "#" or character.isspace() or character in "\"'`":
                query_end = index
                query_complete = True
                break
        if not query_complete:
            self._record_incomplete(
                context,
                phase="query_credential_partition",
                reason="query_scan_character_cap",
                limit=self._MAX_QUERY_SCAN_CHARACTERS,
            )

        spans: list[tuple[int, int]] = []
        cursor = query_start
        field_count = 0
        while cursor <= query_end:
            separator = value.find("&", cursor, query_end)
            field_end = query_end if separator < 0 else separator
            field_complete = separator >= 0 or query_complete
            if field_complete and field_end > cursor:
                field_count += 1
                if field_count > self._MAX_QUERY_FIELD_CANDIDATES:
                    self._record_incomplete(
                        context,
                        phase="query_credential_partition",
                        reason="query_field_candidate_cap",
                        limit=self._MAX_QUERY_FIELD_CANDIDATES,
                    )
                    break
                equals = value.find("=", cursor, field_end)
                if equals > cursor:
                    name = value[cursor:equals]
                    if len(name) > self._MAX_QUERY_NAME_CHARACTERS:
                        self._record_incomplete(
                            context,
                            phase="query_credential_partition",
                            reason="query_name_character_cap",
                            limit=self._MAX_QUERY_NAME_CHARACTERS,
                        )
                    else:
                        value_start = equals + 1
                        if (
                            value_start < field_end
                            and credential_slot_for_name(name, location="query") is not None
                        ):
                            spans.append((value_start, field_end))
            if separator < 0:
                break
            cursor = separator + 1
        return tuple(spans)

    def _record_incomplete(
        self,
        context: AnalysisContext | None,
        *,
        phase: str,
        reason: str,
        limit: int,
        coverage_preserved: bool = False,
    ) -> None:
        if context is None:
            return
        event: dict[str, object] = {
            "component": "secret_detector",
            "rule_id": self.id,
            "phase": phase,
            "reason": reason,
            "partial_results": True,
            "limit": limit,
        }
        if coverage_preserved:
            # Every affected value still reaches the provider/entropy lanes (00_WORKPLAN 2.2).
            event["details"] = {"coverage_preserved": True}
        events = context.metadata.setdefault("analysis_incomplete", [])
        if isinstance(events, list) and event not in events:
            events.append(event)

    def _is_excluded(
        self,
        value: str,
        *,
        property_name: str | None = None,
        exact_secret_context: bool = False,
        source_value_is_plaintext: bool = True,
    ) -> bool:
        """Check if value matches exclusion patterns."""
        for pattern in self.EXCLUDE_PATTERNS:
            if re.match(pattern, value, re.IGNORECASE):
                return True

        # Exact secret assignments also occur in form-validation/help text. Require a narrow
        # credential-noun + instructional grammar so ordinary multi-word passphrases remain visible.
        if (
            source_value_is_plaintext
            and self._CREDENTIAL_HELP_TEXT.match(value)
            and self._CREDENTIAL_POLICY_REQUIREMENT.search(value)
        ):
            return True

        # Exclude scheme URLs without embedded credentials -- re-reported by the Domain/
        # Endpoint detectors, never a secret. Credential-bearing URLs (token=, user:pass@)
        # keep the same guard so they still reach secret detection.
        credential_params = (
            "key=",
            "token=",
            "secret=",
            "password=",
            "auth=",
            "api_key=",
            "apikey=",
            "access_token=",
        )
        if value.startswith(("http://", "https://", "s3://", "gs://", "ws://", "wss://")):
            if "@" not in value and not any(kw in value.lower() for kw in credential_params):
                # Known webhook URLs carry their secret in the PATH (not a query credential), so they
                # are NOT generic scheme-URLs to drop -- let the webhook patterns run (DQ-S03).
                _low = value.lower()
                _webhook_markers = (
                    "hooks.slack.com/services/",
                    "discord.com/api/webhooks/",
                    "discordapp.com/api/webhooks/",
                )
                if not any(m in _low for m in _webhook_markers):
                    return True

        # Inline data: URIs (base64 assets/sourcemaps) are provably not credentials.
        if value.startswith("data:"):
            return True

        # A root-absolute segment is still a path. Exact property/assignment context may retain
        # opaque values; otherwise only credential vocabulary at a semantic word boundary is
        # evidence. Unrelated vocabulary elsewhere on the source line is not evidence.
        if value.startswith("/") and not (
            exact_secret_context
            or (property_name is not None and self._is_secret_property_name(property_name))
        ):
            if "/" not in value[1:]:
                if not source_value_is_plaintext:
                    return False
                return not self._path_has_credential_word(value)
            if not self._path_has_credential_word(value):
                return True

        return False

    @classmethod
    def _is_secret_property_name(cls, property_name: str) -> bool:
        """Return whether an exact property name denotes credential material."""
        return (
            credential_slot_for_name(property_name, location="property") is not None
            or cls._ENCRYPTION_KEY_PROPERTY_NAME.fullmatch(property_name) is not None
            or cls._LEGACY_SECRET_PROPERTY_NAME.fullmatch(property_name) is not None
        )

    @classmethod
    def _path_has_credential_word(cls, value: str) -> bool:
        """Match credential vocabulary only at delimiter or camel-case word boundaries."""
        separated = cls._SEMANTIC_NAME_BOUNDARY.sub(" ", value.lstrip("/"))
        words = {word.casefold() for word in re.split(r"[^A-Za-z0-9]+", separated) if word}
        return bool(words & cls._PATH_CREDENTIAL_WORDS)

    def _session_context_override(
        self,
        *,
        secret_type: str,
        literal_line: int,
        source_content: str,
    ) -> _SessionOverride | None:
        """Downgrade session-like literals found in explicit session/cookie assignment context."""
        if secret_type not in {"jwt_token", "access_token"}:
            return None
        if literal_line <= 0 or not source_content:
            return None

        line_text = self._source_line(source_content, literal_line)
        if not line_text:
            return None
        if not self.SESSION_CONTEXT_PATTERN.search(line_text):
            return None

        return {
            "value_type": "session_token",
            "severity": Severity.MEDIUM,
            "confidence": Confidence.MEDIUM,
        }

    def _source_line(self, source_content: str, line_number: int) -> str:
        """Return a single source line using 1-based line numbers."""
        if line_number <= 0:
            return ""
        lines = source_content.splitlines()
        index = line_number - 1
        if index >= len(lines):
            return ""
        return lines[index]

    def _authenticated_atob_public_role_signatures(
        self,
        analysis: PublicStaticAnalysis,
        *,
        context: AnalysisContext,
        ir_file_hash: str,
    ) -> frozenset[tuple[str, frozenset[tuple[int, int, str]]]]:
        """Return exact encoded occurrences whose authenticated result is public."""
        source_content = context.source_content
        if (
            not analysis.source_binding_valid
            or not source_content
            or context.file_hash != ir_file_hash
        ):
            return frozenset()

        ambiguous_ranges = {
            *analysis.blocked_atob_expression_ranges,
            *analysis._uncertain_atob_expression_ranges,
            *analysis._no_normal_completion_expression_ranges,
        }
        ambiguous_ranges.update(
            expression_range
            for candidate in analysis._degraded_atob_candidates
            for expression_range in candidate.result_expression_ranges
        )

        occurrence_by_candidate: dict[
            int,
            tuple[str, str, frozenset[tuple[int, int, str]]],
        ] = {}
        occurrences_by_result_range: dict[
            tuple[int, int],
            set[tuple[str, str, frozenset[tuple[int, int, str]]]],
        ] = {}
        exact_ranges_by_candidate: dict[int, frozenset[tuple[int, int]]] = {}

        for candidate in analysis.atob_candidates:
            if (
                candidate.source_file_hash != ir_file_hash
                or candidate.decoded_source_spans is None
                or not candidate.decoded_source_spans
                or not candidate.literal_keys
                or not candidate.result_expression_ranges
                or not (0 <= candidate.source_start < candidate.source_end <= len(source_content))
            ):
                continue
            result_ranges = frozenset(candidate.result_expression_ranges)
            if candidate.expression_range in result_ranges or any(
                type(start) is not int
                or type(end) is not int
                or start < 0
                or start >= end
                or expression_range in ambiguous_ranges
                for expression_range in result_ranges
                for start, end in (expression_range,)
            ):
                continue

            occurrence = (
                candidate.decoded_value,
                candidate.encoded_value,
                candidate.literal_keys,
            )
            candidate_key = id(candidate)
            occurrence_by_candidate[candidate_key] = occurrence
            exact_ranges_by_candidate[candidate_key] = result_ranges
            for expression_range in result_ranges:
                occurrences_by_result_range.setdefault(expression_range, set()).add(occurrence)

        proven: set[tuple[str, frozenset[tuple[int, int, str]]]] = set()
        for candidate in analysis.atob_candidates:
            candidate_key = id(candidate)
            candidate_occurrence = occurrence_by_candidate.get(candidate_key)
            candidate_result_ranges = exact_ranges_by_candidate.get(candidate_key)
            if candidate_occurrence is None or candidate_result_ranges is None:
                continue
            if any(
                occurrences_by_result_range.get(expression_range) != {candidate_occurrence}
                for expression_range in candidate_result_ranges
            ):
                continue
            if tuple(self._provider_candidates(candidate.decoded_value, context=context)):
                continue
            if not self._is_excluded(
                candidate.decoded_value,
                source_value_is_plaintext=False,
            ):
                continue
            proven.add((candidate.encoded_value, candidate.literal_keys))
        return frozenset(proven)

    @classmethod
    def _telemetry_label_literal_keys(
        cls,
        ir: IntermediateRepresentation,
    ) -> frozenset[tuple[int, int, str]]:
        """Return exact first-argument literals for closed telemetry API paths."""
        keys: set[tuple[int, int, str]] = set()
        for call in ir.function_calls:
            if call.full_name not in cls._TELEMETRY_LABEL_CALLS or not call.arguments:
                continue
            argument = call.arguments[0]
            if not isinstance(argument, dict) or argument.get("type") != "Literal":
                continue
            value = argument.get("value")
            location = argument.get("loc")
            if not isinstance(value, str) or not isinstance(location, dict):
                continue
            start = location.get("start")
            if not isinstance(start, dict):
                continue
            line = start.get("line")
            column = start.get("column")
            if type(line) is int and line > 0 and type(column) is int and column >= 0:
                keys.add((line, column, value))
        return frozenset(keys)

    def _names_program_code(self, value: str, *name_tables: Mapping[str, object]) -> bool:
        """A whole direct literal equal to an identifier of this file names code (R1-12).

        Variables, functions, classes, parameters (the IR variable table) and static property /
        member names (its property-name table) -- ``"$ZodCheckMaxSize"``, ``"writeBigUInt64BE"``
        -- are code names; a generated credential is never also used as an identifier. Only the
        context-less entropy lane consults this.
        """
        return self._IDENTIFIER_SHAPE.fullmatch(value) is not None and any(
            value in names for names in name_tables
        )

    @classmethod
    def _candidate_safe_string_role(
        cls,
        candidate: _SecretStringCandidate,
        *,
        safe_string_roles: dict[tuple[int, int, str], SafeStringRole],
    ) -> SafeStringRole | None:
        """Return an exact AST-proven role; composed/transformed/credential slots fail closed."""
        if (
            candidate.composed
            or candidate.static_transform is not None
            or len(candidate.literal_keys) != 1
            or (
                candidate.property_name is not None
                and cls._is_secret_property_name(candidate.property_name)
            )
        ):
            return None
        return safe_string_roles.get(next(iter(candidate.literal_keys)))

    def _candidate_has_proven_public_role(
        self,
        candidate: _SecretStringCandidate,
        *,
        value: str,
        source_content: str,
        telemetry_label_literal_keys: frozenset[tuple[int, int, str]],
    ) -> bool:
        """Return whether exact role plus value grammar proves a candidate public."""
        if candidate.static_transform is not None or not value:
            return False

        property_name = candidate.property_name
        if property_name is not None and self._is_secret_property_name(property_name):
            return False
        normalized_property = property_name.casefold() if property_name is not None else None

        if normalized_property in self._CSS_PAINT_PROPERTY_NAMES and self._is_css_paint(value):
            return True
        if self._is_mime_type(value):
            return True
        if normalized_property in self._ICON_PROPERTY_NAMES and self._is_public_identifier_label(
            value
        ):
            return True
        if (
            candidate.literal_keys & telemetry_label_literal_keys
            and self._is_public_identifier_label(value)
        ):
            return True
        if normalized_property in self._ALPHABET_PROPERTY_NAMES and self._is_runtime_alphabet(
            value
        ):
            return True

        prefix = self._candidate_source_prefix(
            candidate,
            source_content,
            radius=self._SAFE_ROLE_CONTEXT_RADIUS,
        )
        if self._ICON_ATTRIBUTE_PREFIX.search(
            prefix
        ) is not None and self._is_public_identifier_label(value):
            return True
        if (
            normalized_property in self._REGEX_PROPERTY_NAMES
            or self._REGEXP_CALL_PREFIX.search(prefix) is not None
        ) and self._is_regexp_grammar(value):
            return True
        if (
            self._PUBLIC_ENUM_VALUE.fullmatch(value) is not None
            and self._PUBLIC_CATALOG_PREFIX.search(prefix) is not None
        ):
            return True
        return self._is_safe_json_document(value)

    @staticmethod
    def _candidate_source_prefix(
        candidate: _SecretStringCandidate,
        source_content: str,
        *,
        radius: int,
    ) -> str:
        source_start = candidate.source_start
        if (
            not source_content
            or type(source_start) is not int
            or not (0 <= source_start <= len(source_content))
        ):
            return ""
        return source_content[max(0, source_start - radius) : source_start]

    @classmethod
    def _is_css_paint(cls, value: str) -> bool:
        return cls._CSS_PAINT.fullmatch(value.strip()) is not None

    @classmethod
    def _is_mime_type(cls, value: str) -> bool:
        return len(value) <= 255 and cls._MIME_TYPE.fullmatch(value.strip()) is not None

    @classmethod
    def _is_public_identifier_label(cls, value: str) -> bool:
        if not (3 <= len(value) <= 128):
            return False
        if cls._PUBLIC_SEPARATED_LABEL.fullmatch(value) is not None:
            parts = re.split(r"[_.:-]+", value)
        else:
            separated = cls._SEMANTIC_NAME_BOUNDARY.sub(" ", value)
            parts = re.findall(r"[A-Za-z]+\d*", separated)
        semantic_parts = [
            part
            for part in parts
            if re.fullmatch(r"(?:[A-Z]?[a-z]{2,}|[A-Z]{2,})(?:\d+)?", part) is not None
        ]
        return len(semantic_parts) >= 2

    @classmethod
    def _is_runtime_alphabet(cls, value: str) -> bool:
        if not (32 <= len(value) <= 128) or any(character.isspace() for character in value):
            return False
        if len(set(value)) < len(value) - 2:
            return False

        long_runs = 0
        run_length = 1
        for previous, current in zip(value, value[1:], strict=False):
            if ord(current) == ord(previous) + 1:
                run_length += 1
                continue
            if run_length >= 8:
                long_runs += 1
            run_length = 1
        if run_length >= 8:
            long_runs += 1
        return long_runs >= 2

    @classmethod
    def _is_regexp_grammar(cls, value: str) -> bool:
        """Return whether a regex-slot value compiles as a regular expression.

        The value is target text, and compiling it can fail with more than ``re.error``:
        OverflowError (a repetition count above the engine maximum, ``a{4294967296}``),
        ValueError (incompatible inline flags such as ``(?u)(?a)``, or a count beyond the int
        string-conversion limit) and RecursionError (deep group nesting). Each of them means the
        same as ``re.error``: the value is not proven to be regular-expression grammar, so it stays
        a secret candidate (an unproven role never suppresses a finding). FutureWarning (possible
        nested set / set operation) and DeprecationWarning (non-ASCII group-reference digits) are
        advice about patterns that DO compile; they are silenced for this one compile, so the
        verdict is the same under every warnings filter (``-W error`` included) and a scan prints
        nothing for them. Rule analysis runs on one thread per process (the serial analysis loop or
        an analysis worker process), so the scoped filter change does not race another detector.
        """
        if not (1 <= len(value) <= 512) or cls._REGEX_META.search(value) is None:
            return False
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", FutureWarning)
            warnings.simplefilter("ignore", DeprecationWarning)
            try:
                re.compile(value)
            except (re.error, OverflowError, ValueError, RecursionError):
                return False
        return True

    def _is_safe_json_document(self, value: str) -> bool:
        if (
            not (2 <= len(value) <= self._MAX_SAFE_JSON_LENGTH)
            or value[0] not in "[{"
            or value[-1] not in "]}"
        ):
            return False
        try:
            document = json.loads(value)
        except (json.JSONDecodeError, RecursionError):
            return False
        if not isinstance(document, (dict, list)):
            return False

        nodes = 0
        saw_leaf = False

        def visit(node: object, *, depth: int, role: str | None = None) -> bool:
            nonlocal nodes, saw_leaf
            nodes += 1
            if depth > self._MAX_SAFE_JSON_DEPTH or nodes > self._MAX_SAFE_JSON_NODES:
                return False
            if isinstance(node, dict):
                for key, child in node.items():
                    if not isinstance(key, str) or self._is_secret_property_name(key):
                        return False
                    if self._looks_like_secret(key) and self._is_high_quality_random(key):
                        return False
                    if not visit(child, depth=depth + 1, role=key.casefold()):
                        return False
                return True
            if isinstance(node, list):
                return all(visit(child, depth=depth + 1) for child in node)
            if node is None or isinstance(node, (bool, int)):
                saw_leaf = True
                return True
            if isinstance(node, float):
                saw_leaf = True
                return math.isfinite(node)
            if not isinstance(node, str):
                return False

            saw_leaf = True
            if role in self._CSS_PAINT_PROPERTY_NAMES and self._is_css_paint(node):
                return True
            if self._is_mime_type(node):
                return True
            if role in self._JSON_ENUM_PROPERTY_NAMES and self._is_public_identifier_label(node):
                return True
            return not (self._looks_like_secret(node) and self._is_high_quality_random(node))

        return visit(document, depth=0) and saw_leaf

    def _candidate_has_secret_context(
        self,
        candidate: _SecretStringCandidate,
    ) -> bool:
        """Require the candidate's exact assignment/property to denote a credential."""
        if candidate.property_name is not None:
            return self._is_secret_property_name(candidate.property_name)
        return candidate.has_exact_credential_slot

    @classmethod
    def _exact_credential_slot_ranges(
        cls,
        root: dict[str, Any] | None,
        wanted: frozenset[tuple[int, int]],
    ) -> frozenset[tuple[int, int]]:
        """Bind qualified outer decoder results to their exact AST destination.

        This only ranks an already qualified candidate. Nested eval coordinates never enter
        this map, and an enclosing call, argument, comment, or adjacent literal is not a slot.
        Exhaustion or a malformed/shared AST leaves all affected candidates at LOW confidence.
        """
        if not wanted or type(root) is not dict:
            return frozenset()
        stack: list[Any] = [root]
        seen: set[int] = set()
        found: set[tuple[int, int]] = set()
        work = 0
        while stack:
            current = stack.pop()
            work += 1
            if work > cls._MAX_CREDENTIAL_SLOT_WORK:
                return frozenset()
            if type(current) not in (dict, list):
                continue
            if id(current) in seen:
                return frozenset()
            seen.add(id(current))
            if type(current) is list:
                if work + len(stack) + len(current) > cls._MAX_CREDENTIAL_SLOT_WORK:
                    return frozenset()
                stack.extend(current)
                continue
            kind = current.get("type")
            target = value = None
            computed = False
            if kind == "VariableDeclarator":
                target, value = current.get("id"), current.get("init")
            elif kind == "AssignmentExpression" and current.get("operator") == "=":
                target, value = current.get("left"), current.get("right")
                if type(target) is dict and target.get("type") == "MemberExpression":
                    computed, target = bool(target.get("computed")), target.get("property")
            elif kind == "Property" and current.get("kind", "init") == "init":
                target, value = current.get("key"), current.get("value")
                computed = bool(current.get("computed"))
            name = None
            if type(target) is dict:
                if target.get("type") == "Identifier" and not computed:
                    name = target.get("name")
                elif target.get("type") == "Literal":
                    name = target.get("value")
            if isinstance(name, str) and cls._is_secret_property_name(name) and type(value) is dict:
                value_range = value.get("range")
                if (
                    type(value_range) is list and len(value_range) == 2
                    and all(type(offset) is int for offset in value_range)
                    and tuple(value_range) in wanted
                ):
                    found.add((value_range[0], value_range[1]))
            if work + len(stack) + len(current) > cls._MAX_CREDENTIAL_SLOT_WORK:
                return frozenset()
            stack.extend(current.values())
        return frozenset(found)

    def _looks_like_secret(self, value: str) -> bool:
        """
        Check if string looks like a secret using multiple heuristics.

        Uses character class diversity, structure analysis, and
        pattern recognition to identify potential secrets.
        """
        # Must have sufficient length
        if len(value) < 16:
            return False

        # Shouldn't look like a word or path
        if " " in value:
            return False

        # URL / endpoint path or a CSS/DOM selector -- reported by the endpoint/domain
        # detectors, and a common entropy false-positive class, not a secret.
        if self._is_url_or_selector(value):
            return False

        # Multi-word code identifier (camelCase / SCREAMING_SNAKE) made of common words --
        # a random opaque token scores ~0 word-coverage, so real secrets are unaffected.
        if self._is_dictionary_identifier(value):
            return False

        # Check character class diversity
        diversity = self._calculate_char_class_diversity(value)
        if diversity < 2:
            return False

        # Check for common non-secret patterns
        if self._is_common_non_secret(value):
            return False

        # Check for base64-like pattern
        if re.match(r"^[A-Za-z0-9+/=_-]+$", value):
            return True

        # Check for hex pattern
        if re.match(r"^[0-9a-fA-F]+$", value):
            return len(value) >= 32

        return True

    # Server-side endpoint extension (optionally followed by a query) and a query string of
    # key=value pairs -- URL/endpoint shapes, not secrets. A real opaque token (base64/hex) has
    # no dot-extension and no "?key=" query, so these never suppress a genuine secret.
    _RE_ENDPOINT_EXT = re.compile(
        r"\.(?:do|jsp|jspx|action|php|phtml|aspx|ashx|asmx|jsf|cgi)(?:\?|$)", re.IGNORECASE
    )
    _RE_QUERY_STRING = re.compile(r"[?&][A-Za-z_][\w.-]*=")

    def _is_url_or_selector(self, value: str) -> bool:
        """Return True for URL/endpoint paths and CSS/DOM selectors (not secrets)."""
        # CSS / DOM selector (class, id, attribute, pseudo-class).
        if value[:1] in ".#[:":
            return True
        # Server-side endpoint path (.do/.jsp/...) or a key=value query string.
        if self._RE_ENDPOINT_EXT.search(value) or self._RE_QUERY_STRING.search(value):
            return True
        return False

    # Common English + web/UI/e-commerce words used to recognize multi-word CODE IDENTIFIERS
    # (camelCase / SCREAMING_SNAKE) that the entropy heuristic otherwise flags as secrets. A
    # random opaque token (base64/hex/api-key) tokenizes into NON-word segments -> ~0 coverage,
    # so genuine secrets are never suppressed by this filter (empirically 0 FN on a real-secret
    # battery; identifiers score >=0.70, secrets <=0.21).
    _COMMON_WORDS = frozenset(
        """
the and for are but not you all can has was one our out get use new now way each which their
time will about would there could other after first also some what when your from they know want
been good much more most over such only into than them then these list item view page data name
type code text link user role edit save load send open close click show hide next prev back home
main menu nav head header foot footer side title body content search result filter sort order
cart cash card coupon download upload notify prefer request response error success message
confirm cancel submit change detail details delete remove create update select option popup pop
modal dialog button input label field value check valid invalid login logout signin signup password
account member profile address receiver payment deliver delivery goods good product products
review comment rating star image photo file files before after already exceeded limit count
total price amount number step ref msg btn img src url api crit restock stock wish event guide
agent receipt claim refund group ecard preview enlarge zoom toggle class bool boolean string
array object index window frame form info method function return null default handler http name
paymentchange previous order cancel confirm claim prefer detail notify request receipt card cash
""".split()
    )

    def _identifier_word_coverage(self, value: str) -> float:
        """Fraction of a value's letters that belong to common-word segments (camelCase /
        SCREAMING_SNAKE tokenization). ~1.0 for word identifiers, ~0.0 for opaque tokens."""
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value) is None:
            return 0.0
        tokens = [t for t in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", value) if t]
        if len(tokens) < 2:
            return 0.0
        alpha_total = sum(len(t) for t in tokens)
        if not alpha_total:
            return 0.0
        covered = sum(len(t) for t in tokens if t.lower() in self._COMMON_WORDS)
        return covered / alpha_total

    def _is_dictionary_identifier(self, value: str) -> bool:
        """Multi-word camelCase / SCREAMING_SNAKE code identifier (e.g. loginPwBeforePopup,
        COUPON_DOWNLOAD_LIMIT_EXCEEDED), not a secret."""
        return len(value) <= 48 and self._identifier_word_coverage(value) >= 0.70

    def _calculate_char_class_diversity(self, value: str) -> int:
        """
        Calculate number of distinct character classes in string.

        Returns count of: uppercase, lowercase, digits, special chars
        """
        classes = 0
        if any(c.isupper() for c in value):
            classes += 1
        if any(c.islower() for c in value):
            classes += 1
        if any(c.isdigit() for c in value):
            classes += 1
        if any(not c.isalnum() for c in value):
            classes += 1
        return classes

    def _is_common_non_secret(self, value: str) -> bool:
        """Check if value is a common non-secret pattern."""
        # Common hash/ID formats that aren't secrets
        non_secret_patterns = [
            # Git commit hashes (40 hex chars)
            r"^[0-9a-f]{40}$",
            # Short git hashes
            r"^[0-9a-f]{7,8}$",
            # Common version strings (END-anchored so a secret merely STARTING with a version is not
            # excluded -- DQ-S05). Allow REPEATED dot/dash/plus pre-release+build segments so real
            # multi-segment SemVer (15.0.0-canary.abc, 1.2.3+sha.5114f85) stays excluded, while a
            # version-PREFIXED secret with no separator (1.2.3abcdef...) is NOT excluded.
            r"^v?\d+\.\d+\.\d+(?:[.+-][0-9A-Za-z]+)*$",
            # Date-like strings (END-anchored, optional ISO time/zone suffix)
            r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?(?:Z|[+-]\d{2}:?\d{2})?$",
            # Common build identifiers
            r"^build[_-]?[0-9a-f]+$",
            # CSS class names
            r"^[a-z]+(-[a-z0-9]+)+$",
            # Webpack chunk names
            r"^(chunk|vendors|main|runtime)[~\-.]",
            # Valid dotted DNS hostname, optional :port (always re-reported by DomainDetector,
            # never a secret) -- e.g. sso.example.com or sso.example.com:8070
            r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?::\d+)?$",
            # Webpack/content-hash asset filename (e.g. app.4f3c2b1a.chunk.js)
            r"^[a-z0-9_.-]+\.[0-9a-f]{6,}\.(?:js|mjs|cjs|css|map|chunk\.js)$",
            # 4+ segment lowercase dotted namespace / i18n key (no hex/secret structure)
            r"^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*){3,}$",
            # 2+ delimited key=value pairs: window.open feature specs
            # ("width=430,height=317,scrollbars=no"), query strings ("a=1&b=2&c=3"), inline
            # style specs -- structured config, not an opaque secret token. An optional leading
            # delimiter handles concatenation tails (",resizable=no,scrollbars=no,status=no").
            # A single "key=value" is NOT filtered (that could be "token=<secret>").
            r"^[,;&]?\s*[A-Za-z_][\w.-]*=[^=&,;]*(?:[,;&]\s*[A-Za-z_][\w.-]*=[^=&,;]*)+$",
            # 4+ pipe-separated identifier tokens: a minifier reserved-word list
            # ("null|httpRequest|function|return|if|var|GET|..."), never a secret.
            r"^[A-Za-z_$][\w$]*(?:\|[A-Za-z_$][\w$]*){3,}$",
        ]

        for pattern in non_secret_patterns:
            if re.match(pattern, value, re.IGNORECASE):
                return True

        return False

    def _calculate_entropy(self, value: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not value:
            return 0.0

        freq: dict[str, int] = {}
        for c in value:
            freq[c] = freq.get(c, 0) + 1

        entropy = 0.0
        for count in freq.values():
            p = count / len(value)
            entropy -= p * math.log2(p)

        return entropy

    def _calculate_normalized_entropy(self, value: str) -> float:
        """
        Calculate normalized entropy (bits per character).

        Normalized entropy is useful for comparing strings of different lengths.
        Maximum theoretical entropy for printable ASCII is about 6.57 bits.
        """
        if not value:
            return 0.0

        entropy = self._calculate_entropy(value)

        # Normalize by maximum possible entropy
        unique_chars = len(set(value))
        if unique_chars <= 1:
            return 0.0

        max_entropy = math.log2(unique_chars)
        return entropy / max_entropy if max_entropy > 0 else 0.0

    def _calculate_bigram_entropy(self, value: str) -> float:
        """
        Calculate entropy based on character bigrams.

        This helps detect patterns in randomness - true random strings
        should have high bigram entropy, while passwords with patterns
        (like 'Password123!') will have lower bigram entropy.
        """
        if len(value) < 3:
            return 0.0

        bigrams = [value[i : i + 2] for i in range(len(value) - 1)]

        freq: dict[str, int] = {}
        for bg in bigrams:
            freq[bg] = freq.get(bg, 0) + 1

        entropy = 0.0
        total = len(bigrams)
        for count in freq.values():
            p = count / total
            entropy -= p * math.log2(p)

        return entropy

    def _is_high_quality_random(self, value: str) -> bool:
        """
        Check if a string appears to be high-quality random data.

        Uses multiple entropy metrics to distinguish true secrets
        from low-quality random strings or patterns.
        """
        # Basic entropy check
        basic_entropy = self._calculate_entropy(value)
        if basic_entropy < self.entropy_threshold:
            return False

        # Normalized entropy should be high (> 0.8)
        normalized = self._calculate_normalized_entropy(value)
        if normalized < 0.75:
            return False

        # For longer strings, check bigram entropy
        if len(value) >= 20:
            bigram_entropy = self._calculate_bigram_entropy(value)
            # Bigram entropy should be at least 2.0 for quality randomness
            if bigram_entropy < 2.0:
                return False

        # Check for repetitive patterns
        if self._has_repetitive_pattern(value):
            return False

        return True

    def _has_repetitive_pattern(self, value: str) -> bool:
        """Check if string contains repetitive patterns."""
        # Check for repeating substrings
        length = len(value)

        for pattern_len in range(1, min(length // 2 + 1, 16)):
            pattern = value[:pattern_len]
            repeated = pattern * (length // pattern_len + 1)
            if repeated[:length] == value:
                return True

        # Check for common repeating patterns
        for pattern in ["123", "abc", "xyz", "000", "aaa"]:
            if pattern * 3 in value.lower():
                return True

        return False
