"""
Secret detector.

Detects hardcoded secrets, API keys, tokens, and credentials.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import TypedDict

from bundleInspector.reporter.redaction import credential_slot_for_name
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.detectors.flags import match_feature_flag_key
from bundleInspector.rules.detectors.public_config import (
    PublicConfigurationMatch,
    PublicStaticAnalysis,
    decoded_source_provenance_payload,
    iter_public_configuration_matches,
    public_static_analysis,
    residuals_after_spans,
    source_bound_ir_view,
)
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
    analysis_value: str | None = field(default=None, repr=False)
    static_transform: str | None = None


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
    ]

    SESSION_CONTEXT_PATTERN = re.compile(
        r"(?:session(?:[_-]?(?:id|token|key))?|sess(?:ion|id)?|jsessionid|phpsessid|"
        r"connect\.sid|nextauth\.session-token|next-auth\.session-token|"
        r"session_cookie|cookie_token|cookie)",
        re.IGNORECASE,
    )

    # Complete identifiers considered by the bounded entropy-context fallback. Their semantic
    # meaning is delegated to the same exact-slot classifier used for AST property names.
    _SECRET_CONTEXT_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_-]*")
    _SECRET_CONTEXT_RADIUS = 64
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
        emitted_occurrences: set[tuple[str, int]] = set()
        emitted_transformed_entropy_occurrences: set[tuple[str, int, int, int]] = set()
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
        safe_string_roles = collect_safe_string_roles(ir, context)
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
            literal_provenance_is_usable = bool(
                literal.decoded_source_provenance_version == 1
                and literal.source_coordinate_space == "unicode_code_point"
                and literal.source_file_hash == ir.file_hash
                and not static_analysis.source_offsets_are_utf16
                and context.file_hash == ir.file_hash
                and self._literal_source_matches(literal, context.source_content)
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

        for atob_candidate in static_analysis.atob_candidates:
            string_candidates.append(
                _SecretStringCandidate(
                    value=atob_candidate.encoded_value,
                    line=atob_candidate.line,
                    column=atob_candidate.column,
                    ast_node_type="CallExpression",
                    composed=atob_candidate.composed,
                    public_matches=iter_public_configuration_matches(
                        atob_candidate.decoded_value,
                        context=context,
                    ),
                    source_start=atob_candidate.source_start,
                    source_end=atob_candidate.source_end,
                    decoded_source_spans=atob_candidate.decoded_source_spans,
                    source_file_hash=atob_candidate.source_file_hash,
                    literal_keys=atob_candidate.literal_keys,
                    property_name=None,
                    analysis_value=atob_candidate.decoded_value,
                    static_transform="atob",
                )
            )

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
                emitted_occurrences.add((reported_value, secret_candidate.line))
                if transformed:
                    resolved_start = 0
                    resolved_end = len(reported_value)
                    column = secret_candidate.column
                    matched_text = reported_value
                else:
                    resolved_start = provider.start
                    resolved_end = provider.end
                    provider_column = (
                        len(secret_candidate.value[: provider.start].encode("utf-16-le")) // 2
                        if static_analysis.source_offsets_are_utf16
                        else provider.start
                    )
                    column = (
                        secret_candidate.column
                        if secret_candidate.composed
                        else secret_candidate.column + provider_column
                    )
                    matched_text = provider.matched_text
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
                yield RuleResult(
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

            structured_secret = self._structured_assignment_secret(
                secret_candidate,
                provider_candidates=provider_candidates,
            )
            if structured_secret is not None:
                secret_type, severity, confidence = structured_secret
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
                occurrence = (secret_candidate.value, secret_candidate.line)
                if occurrence not in emitted_occurrences:
                    emitted_occurrences.add(occurrence)
                    structured_metadata: dict[str, object] = {
                        "matched_text": secret_candidate.value,
                        "match_uses_capture_group": True,
                        "matched_pattern_type": secret_type,
                        "contextual_type_override": None,
                        "static_composed": True,
                        "source_assignment_match": True,
                        "resolved_match_start": 0,
                        "resolved_match_end": len(secret_candidate.value),
                    }
                    structured_metadata.update(
                        self._decoded_source_metadata(
                            secret_candidate,
                            value_start=0,
                            value_end=len(secret_candidate.value),
                            file_hash=ir.file_hash,
                        )
                    )
                    yield RuleResult(
                        rule_id=self.id,
                        category=self.category,
                        severity=severity,
                        confidence=confidence,
                        title=f"Hardcoded {secret_type.replace('_', ' ').title()}",
                        description=f"Found hardcoded {secret_type} in source code",
                        extracted_value=secret_candidate.value,
                        value_type=secret_type,
                        line=secret_candidate.line,
                        column=secret_candidate.column,
                        ast_node_type=secret_candidate.ast_node_type,
                        tags=["secret", secret_type],
                        metadata=structured_metadata,
                    )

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

        # Scan source content for assignment context, but emit only exact residual candidates.
        if context.source_content:
            source_content = context.source_content
            line_starts = [0]
            line_starts.extend(
                match.end() for match in re.finditer(r"\r\n|[\n\r\u2028\u2029]", source_content)
            )
            exact_public_ranges = static_analysis.exact_public_expression_ranges
            for pattern, secret_type, severity, confidence in self._COMPILED_GENERIC_PATTERNS:
                for match in pattern.finditer(source_content):
                    capture_index = (
                        1 if match.lastindex is not None and match.group(1) is not None else 0
                    )
                    matched_value = match.group(capture_index)
                    capture_start, capture_end = match.span(capture_index)
                    capture_coordinate_start = (
                        len(source_content[:capture_start].encode("utf-16-le")) // 2
                        if static_analysis.source_offsets_are_utf16
                        else capture_start
                    )
                    capture_coordinate_end = (
                        len(source_content[:capture_end].encode("utf-16-le")) // 2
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
                        line_index = bisect_right(line_starts, absolute_start) - 1
                        line = line_index + 1
                        occurrence = (provider.value, line)
                        if occurrence in emitted_occurrences:
                            continue
                        emitted_occurrences.add(occurrence)
                        line_prefix = source_content[line_starts[line_index] : absolute_start]
                        column = (
                            len(line_prefix.encode("utf-16-le")) // 2
                            if static_analysis.source_offsets_are_utf16
                            else len(line_prefix)
                        )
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
                        yield RuleResult(
                            rule_id=self.id,
                            category=self.category,
                            severity=effective_severity,
                            confidence=effective_confidence,
                            title=(f"Hardcoded {effective_secret_type.replace('_', ' ').title()}"),
                            description=(f"Found hardcoded {effective_secret_type} in source code"),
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
                        )
                    for residual, offset in self._secret_residuals(
                        matched_value,
                        excluded_spans,
                        context,
                    ):
                        if len(residual) < 8 or self._is_excluded(
                            residual,
                            exact_secret_context=True,
                        ):
                            continue
                        absolute_start = capture_start + offset
                        line_index = bisect_right(line_starts, absolute_start) - 1
                        line = line_index + 1
                        if (residual, line) in emitted_occurrences:
                            continue
                        emitted_occurrences.add((residual, line))
                        line_prefix = source_content[line_starts[line_index] : absolute_start]
                        column = (
                            len(line_prefix.encode("utf-16-le")) // 2
                            if static_analysis.source_offsets_are_utf16
                            else len(line_prefix)
                        )
                        yield RuleResult(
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
                        )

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
            transformed_occurrence = (
                reported_value,
                entropy_candidate.line,
                offset,
                offset + len(value),
            )
            if transformed and exact_secret_context:
                if transformed_occurrence in emitted_transformed_entropy_occurrences:
                    continue
            elif (
                reported_value,
                entropy_candidate.line,
            ) in emitted_occurrences and not raw_atob_source:
                continue
            if raw_atob_source and source_signature in classified_atob_source_signatures:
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
                        counter_key = self._SAFE_ROLE_COUNTER_KEYS[safe_role]
                        suppression_counts[counter_key] += 1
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
            # Context gate: demote (never drop) high-entropy blobs on lines without secret
            # vocabulary, so real credential-context secrets rank above bland random strings.
            if not exact_secret_context and not self._candidate_has_secret_context(
                entropy_candidate,
                source_content=context.source_content or "",
            ):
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

            yield RuleResult(
                rule_id=self.id,
                category=self.category,
                severity=Severity.MEDIUM,
                confidence=confidence,
                title="Potential Hardcoded Secret",
                description=f"High-entropy string found (entropy: {entropy:.2f}, normalized: {normalized:.2f})",
                extracted_value=reported_value,
                value_type="potential_secret",
                line=entropy_candidate.line,
                column=(
                    entropy_candidate.column
                    if transformed or entropy_candidate.composed
                    else entropy_candidate.column
                    + (
                        len(entropy_candidate.value[:offset].encode("utf-16-le")) // 2
                        if static_analysis.source_offsets_are_utf16
                        else offset
                    )
                ),
                ast_node_type=entropy_candidate.ast_node_type,
                tags=tags,
                metadata=entropy_metadata,
            )
            if transformed and exact_secret_context:
                emitted_transformed_entropy_occurrences.add(transformed_occurrence)
            else:
                emitted_occurrences.add((reported_value, entropy_candidate.line))

    def _structured_assignment_secret(
        self,
        candidate: _SecretStringCandidate,
        *,
        provider_candidates: tuple[_ProviderCandidate, ...],
    ) -> tuple[str, Severity, Confidence] | None:
        if (
            not candidate.composed
            or candidate.static_transform is not None
            or not candidate.property_name
            or provider_candidates
            or self._is_excluded(
                candidate.value,
                property_name=candidate.property_name,
            )
        ):
            return None
        synthetic = f'{candidate.property_name}="{candidate.value}"'
        for pattern, secret_type, severity, confidence in self._COMPILED_GENERIC_PATTERNS:
            match = pattern.fullmatch(synthetic)
            if match is None:
                continue
            capture_index = 1 if match.lastindex is not None and match.group(1) is not None else 0
            if match.group(capture_index) == candidate.value:
                return secret_type, severity, confidence
        return None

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
        emitted = 0
        for pattern, secret_type, severity, required in self._COMPILED_SECRET_PATTERNS:
            if required is not None and required not in value:
                continue
            for match in pattern.finditer(value):
                if emitted >= self._MAX_PROVIDER_CANDIDATES:
                    self._record_incomplete(
                        context,
                        phase="provider_match",
                        reason="provider_candidate_cap",
                        limit=self._MAX_PROVIDER_CANDIDATES,
                    )
                    return
                capture_index = (
                    1 if match.lastindex is not None and match.group(1) is not None else 0
                )
                start, end = match.span(capture_index)
                yield _ProviderCandidate(
                    start=start,
                    end=end,
                    value=match.group(capture_index),
                    matched_text=match.group(0),
                    value_type=secret_type,
                    severity=severity,
                    uses_capture_group=capture_index != 0,
                )
                emitted += 1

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
        if not (1 <= len(value) <= 512) or cls._REGEX_META.search(value) is None:
            return False
        try:
            re.compile(value)
        except re.error:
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
        *,
        source_content: str,
    ) -> bool:
        """Return exact-slot or bounded token evidence for one entropy candidate.

        A known property is authoritative in both directions: a credential slot is evidence, while
        a public or ordinary property cannot borrow vocabulary elsewhere in a minified line. When
        no slot is available, inspect at most a fixed-size prefix/suffix around the source span.
        Candidate source ranges have already been normalized to Python code-point offsets by the
        static string analyzer, including when the parser originally reported UTF-16 positions.
        """
        if candidate.property_name is not None:
            return self._is_secret_property_name(candidate.property_name)
        if not source_content:
            return False

        source_start = candidate.source_start
        source_end = candidate.source_end
        if (
            type(source_start) is not int
            or type(source_end) is not int
            or not (0 <= source_start < source_end <= len(source_content))
        ):
            return False

        radius = self._SECRET_CONTEXT_RADIUS
        return self._range_has_secret_context(
            source_content,
            max(0, source_start - radius),
            source_start,
        ) or self._range_has_secret_context(
            source_content,
            source_end,
            min(len(source_content), source_end + radius),
        )

    @classmethod
    def _range_has_secret_context(cls, source_content: str, start: int, end: int) -> bool:
        """Search a bounded source interval without creating token boundaries at slice edges."""
        if start >= end:
            return False
        scan_start = max(0, start - 1)
        scan_end = min(len(source_content), end + 1)
        return any(
            start <= match.start()
            and match.end() <= end
            and cls._is_secret_property_name(match.group(0))
            for match in cls._SECRET_CONTEXT_IDENTIFIER.finditer(
                source_content,
                scan_start,
                scan_end,
            )
        )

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
