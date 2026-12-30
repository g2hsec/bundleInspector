"""
Context-based false positive filter.

Analyzes surrounding code context to reduce false positives
in secret and other detection rules.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from bundleInspector.core.dedup import (
    CONTENT_ALIAS_COUNT_METADATA_KEY,
    CONTENT_ALIAS_URLS_METADATA_KEY,
    MAX_CONTENT_ALIAS_SAMPLE,
    MAX_SOURCE_ALIAS_URLS,
    SOURCE_ALIAS_URLS_METADATA_KEY,
    STRONGEST_CONTENT_LOCATION_METADATA_KEY,
)
from bundleInspector.core.url_utils import safe_urlsplit as urlsplit
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.semantic_evidence import (
    TrustedEndpointFindingAuthority,
    TrustedRouteFindingAuthority,
    semantic_context_filter_decisions,
)
from bundleInspector.rules.source_context import credential_source_context
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Finding,
    IntermediateRepresentation,
    Severity,
)

# Severity ordering: higher index = more severe
_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_CONFIDENCE_ORDER = {
    Confidence.LOW: 0,
    Confidence.MEDIUM: 1,
    Confidence.HIGH: 2,
}

# Low-structure heuristic secret value_types -- assignment-context matches (SecretDetector
# GENERIC_PATTERNS) and the entropy path ("potential_secret"). These may still be hard-dropped as
# FPs by the context filter. Everything else in Category.SECRET is a NAMED provider match and is
# protected from the hard drop (DQ-C01). Mirrors SecretDetector.GENERIC_PATTERNS value_types.
_GENERIC_SECRET_VALUE_TYPES = frozenset(
    {
        "potential_secret",
        "generic_secret",
        "api_key",
        "secret_key",
        "session_token",
        "access_token",
        "auth_token",
        "auth_header",
    }
)

# Provider formats that identify themselves by a distinctive literal prefix or complete structural
# grammar (AKIA/ASIA..., ghp_/github_pat_, sk_live_, xox?-, AIza, SG., key-, sk-proj-, sk-ant-, npm_,
# glpat-, scheme://user:pass@host, PEM headers, ...). The variable/key-NAME heuristic must not demote
# them (SEC-02): ``accessKeyId``/``id``/``path``/``default...`` describe the slot, not the value. Only
# documentation/test-context names (example, demo, mock, docs, ...) still demote them. Weakly structured
# patterns (hex/digit shapes, context-captured values) are deliberately absent.
_SELF_IDENTIFYING_PROVIDER_TYPES = frozenset(
    {
        "airtable_pat",
        "anthropic_api_key",
        "aws_access_key",
        "aws_temp_access_key",
        "azure_connection_string",
        "bitbucket_app_password",
        "cloudflare_api_token",
        "database_url",
        "digitalocean_oauth",
        "digitalocean_pat",
        "digitalocean_refresh",
        "discord_webhook",
        "figma_pat",
        "github_fine_grained_pat",
        "github_oauth",
        "github_pat",
        "github_refresh_token",
        "github_server_token",
        "github_user_token",
        "gitlab_pat",
        "gitlab_pipeline_token",
        "gitlab_runner_token",
        "google_api_key",
        "google_oauth_token",
        "huggingface_token",
        "linear_api_key",
        "mailgun_api_key",
        "mongodb_connection_string",
        "mysql_connection_string",
        "newrelic_user_key",
        "notion_token",
        "npm_access_token",
        "openai_api_key",
        "openai_project_key",
        "paypal_access_token",
        "paypal_client_secret",
        "pgp_private_key",
        "planetscale_password",
        "planetscale_token",
        "postgres_connection_string",
        "private_key",
        "pypi_api_token",
        "redis_connection_string",
        "replicate_api_key",
        "sendgrid_api_key",
        "sentry_auth_token",
        "shopify_access_token",
        "shopify_custom_app_token",
        "shopify_private_app_token",
        "shopify_shared_secret",
        "slack_token",
        "slack_webhook",
        "square_access_token",
        "square_oauth_secret",
        "square_sandbox_token",
        "stripe_restricted_key",
        "stripe_secret_key",
        "stripe_test_key",
        "stripe_webhook_secret",
        "supabase_service_key",
        "vercel_token",
    }
)
# A self-identifying prefix around placeholder/example text is not a credential exposure.
_PROVIDER_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "xxxx",
    "****",
    "your_",
    "your-",
    "<",
    "${",
    "{{",
    "changeme",
    "redacted",
    "dummy",
)
# Connection URLs (``scheme://user:password@host/db``) carry their credential only in the password
# component; host, port and database names are not credential text (``db.example.com``,
# ``example_db``), so the placeholder decision looks at the password alone (R1-13). There, template
# and mask syntax marks a placeholder anywhere, a placeholder word only when the password is made of
# placeholder/field words (``example``, ``dummy_password``; not ``Dummy-Xk29...``), and a default
# password such as ``changeme`` is a working credential, not a placeholder.
_CONNECTION_URL_PROVIDER_TYPES = frozenset(
    {
        "database_url",
        "mongodb_connection_string",
        "mysql_connection_string",
        "postgres_connection_string",
        "redis_connection_string",
    }
)
_PASSWORD_PLACEHOLDER_SYNTAX_MARKERS = ("xxxx", "****", "<", "${", "{{")
_PASSWORD_PLACEHOLDER_PREFIXES = ("your_", "your-")
_PASSWORD_PLACEHOLDER_WORDS = ("placeholder", "redacted", "example", "dummy")
# Longest first so ``password`` is removed before its prefix ``pass``.
_PASSWORD_FIELD_WORDS = ("password", "passwd", "secret", "pass", "pwd")
_MAX_CONNECTION_URL_USERINFO = 1024
# Tag / metadata of the test-or-mock location demotion (R3-04): every such demotion is auditable.
_TEST_CONTEXT_TAG = "test-context"
_TEST_CONTEXT_REASON_KEY = "test_context_reason"
_SEVERITY_ONE_STEP_DOWN = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
}


def _location_path(location: str) -> str:
    """The path of an analysed location; scheme, host, query and fragment are never test context.

    A remote asset (``https://app.test.acme-corp.com/static/js/main.js``) is judged on its URL
    path only (R3-04). A Windows drive path is a filesystem path as a whole (``urlsplit`` would read
    ``C:`` as a scheme, and ``#`` / ``?`` are legal file-name characters); a relative path, a UNC
    path and a malformed URL are paths as well.
    """
    if len(location) >= 2 and location[1] == ":" and location[0].isalpha():
        return location
    return urlsplit(location).path


# Static-transform metadata value -> required transform tag (occurrence-key multiplicity).
_TRANSFORM_TAGS = {
    "base64_literal": "static-transform-base64-literal",
    "atob": "static-transform-atob",
    "buffer_base64": "static-transform-base64",
}


@dataclass
class ContextSignal:
    """A context signal that affects confidence."""

    name: str
    is_false_positive: bool
    confidence_adjustment: float  # -1.0 to +1.0
    reason: str


# Compiled once: the example/sample/demo line marker used by _check_line_context.
_EXAMPLE_LINE_RE = re.compile(r"@example\b|\b(example|sample|demo)\s*:", re.IGNORECASE)
_CONSOLE_CALL_RE = re.compile(r"console\.\w+\s*\(")
_UNSET = object()  # sentinel: distinguishes "not cached" from a cached None result
_MAX_TRANSFORMED_DECODED_LENGTH = 16_384
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")


class ContextFilter:
    """
    Filter findings based on surrounding code context.

    Reduces false positives by analyzing:
    - Variable names (uuid, hash, version -> likely not secrets)
    - Assignment context (is the value assigned to a known non-secret var)
    - File context (test files, mock data, example configs)
    - Structural patterns (arrays of similar values, lookup tables)
    - Duplicate detection (same value across multiple patterns)
    """

    # Variable names that indicate non-secret values
    NON_SECRET_VAR_NAMES = {
        "uuid",
        "guid",
        "id",
        "uid",
        "objectid",
        "hash",
        "checksum",
        "digest",
        "md5",
        "sha1",
        "sha256",
        "sha512",
        "version",
        "ver",
        "revision",
        "rev",
        "timestamp",
        "time",
        "date",
        "created",
        "updated",
        "expires",
        "nonce",
        "salt",
        "iv",
        "color",
        "colour",
        "hex",
        "regex",
        "pattern",
        "regexp",
        "classname",
        "classnames",
        "css",
        "style",
        "mimetype",
        "contenttype",
        "encoding",
        "charset",
        "locale",
        "lang",
        "language",
        "timezone",
        "placeholder",
        "example",
        "sample",
        "demo",
        "test",
        "mock",
        "doc",
        "docs",
        "readme",
        "documentation",
        "guide",
        "tutorial",
        "snippet",
        "default",
        "fallback",
        "name",
        "label",
        "title",
        "description",
        "text",
        "message",
        "path",
        "route",
        "pathname",
        "dirname",
        "filename",
        "type",
        "kind",
        "category",
        "status",
        "state",
        "format",
        "template",
        "layout",
    }
    # The subset of NON_SECRET_VAR_NAMES that denotes documentation/test context rather than the
    # slot's data type. Only these still demote a self-identifying provider credential (SEC-02).
    DOCUMENTATION_CONTEXT_VAR_NAMES = frozenset(
        {
            "placeholder",
            "example",
            "sample",
            "demo",
            "test",
            "mock",
            "doc",
            "docs",
            "readme",
            "documentation",
            "guide",
            "tutorial",
            "snippet",
        }
    )

    # File path patterns indicating test/mock context
    TEST_FILE_PATTERNS = [
        r"[/\\]tests?[/\\]",
        r"[/\\]__tests__[/\\]",
        r"[/\\]spec[/\\]",
        r"[/\\]__mocks__[/\\]",
        r"[/\\]fixtures?[/\\]",
        r"[/\\]stubs?[/\\]",
        r"\.test\.",
        r"\.spec\.",
        r"\.mock\.",
        r"\.example\.",
        r"\.sample\.",
    ]

    # String patterns that look like non-secret structured data
    NON_SECRET_VALUE_PATTERNS = [
        # CSS-like hex colors
        r"^#[0-9a-fA-F]{3,8}$",
        # Semantic version strings (anchored: unanchored "^\d+\.\d+\.\d+" also
        # matched — and silently dropped — real secrets that merely START with
        # digit.digit.digit, e.g. "12.34.5678deadbeefcafe"). Allow repeated
        # dot/dash/plus pre-release+build segments so real multi-segment SemVer
        # (1.2.3-canary.abc, 1.2.3+sha.5114f85) stays excluded (DQ-S05).
        r"^v?\d+\.\d+\.\d+(?:[.+-][0-9A-Za-z]+)*$",
        # ISO date strings (END-anchored so a secret merely STARTING with a date is not dropped --
        # DQ-S05; optional ISO time/zone suffix stays excluded)
        r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?(?:Z|[+-]\d{2}:?\d{2})?$",
        # Email addresses (not secrets themselves)
        r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$",
        # MIME types
        r"^(application|text|image|audio|video|multipart)/[a-z0-9.+-]+$",
        # File extensions
        r"^\.[a-z]{2,5}$",
        # Simple word-based strings (spaces, natural language)
        r"^[a-zA-Z]+(\s[a-zA-Z]+){2,}$",
        # CSS class names (kebab-case with multiple segments)
        r"^[a-z][a-z0-9]*(-[a-z0-9]+){2,}$",
        # URL paths without credentials or credential-like query params
        r"^https?://[a-zA-Z0-9.-]+(?::\d+)?(/[^?]*)?(\?(?!.*(key=|token=|secret=|password=|auth=|api_key=|apikey=|access_token=))[^@]*)?$",
    ]

    def __init__(self) -> None:
        self._compiled_test_patterns = [
            re.compile(p, re.IGNORECASE) for p in self.TEST_FILE_PATTERNS
        ]
        self._compiled_value_patterns = [re.compile(p) for p in self.NON_SECRET_VALUE_PATTERNS]

    # Endpoint value types whose resolved path makes a bare `api_path` fragment redundant.
    ENDPOINT_VALUE_TYPES = ("api_endpoint", "full_url", "websocket_url")

    @staticmethod
    def _normalize_endpoint_path(value: str) -> str:
        """Extract the path portion of an endpoint value (query/fragment stripped)."""
        if value.startswith(("http://", "https://", "ws://", "wss://")):
            path = urlsplit(value).path or "/"
        else:
            path = value
        return path.split("?", 1)[0].split("#", 1)[0]

    def _endpoint_paths(self, findings: list[Finding], file_url: str = "") -> set[str]:
        """Resolved same-origin/relative endpoint paths used for api_path deduplication.

        An absolute third-party URL with ``/api/x`` must not suppress the application's relative
        ``/api/x``.  Relative values are always eligible; absolute values are eligible only when
        their host matches the analyzed file's host.
        """
        paths: set[str] = set()
        file_host = urlsplit(file_url).netloc.lower() if file_url else ""
        for finding in findings:
            if (
                finding.category == Category.ENDPOINT
                and finding.value_type in self.ENDPOINT_VALUE_TYPES
            ):
                value = finding.extracted_value or ""
                if value.startswith(("http://", "https://", "ws://", "wss://", "//")):
                    parsed = urlsplit("https:" + value if value.startswith("//") else value)
                    base_url = str((finding.metadata or {}).get("base_url") or "").rstrip("/")
                    derived_from_client_base = bool(base_url and value.startswith(base_url + "/"))
                    if not derived_from_client_base and (
                        not file_host or parsed.netloc.lower() != file_host
                    ):
                        continue
                paths.add(self._normalize_endpoint_path(finding.extracted_value))
        return paths

    def _is_redundant_api_path(self, finding: Finding, endpoint_paths: set[str]) -> bool:
        """
        True ONLY when this `api_path` fragment EXACTLY equals a resolved endpoint path in the same
        file. Exact match (not prefix): a prefix relationship links DISTINCT endpoints, and the old
        `endpoint.startswith(trimmed + '/')` clause was host-agnostic (endpoint_paths are bare
        paths), so an unrelated THIRD-PARTY URL like `.../api/admin/delete/log` would delete the
        app's own `/api/admin/delete` -- silently dropping a real first-party endpoint. Exact-match
        loses zero detection (the resolved endpoint already carries the identical path).
        """
        raw = finding.extracted_value
        trimmed = raw.split("?", 1)[0].rstrip("/")
        if not trimmed:
            return False
        for endpoint in endpoint_paths:
            if endpoint == trimmed or endpoint == raw:
                return True
        return False

    def _ensure_line_cache(self, source_content: str) -> tuple[list[str], list[int]]:
        """Split source into lines + line-start offsets ONCE per source, and hold per-line result
        caches. All the per-finding context helpers (_check_line_context /
        _is_line_in_block_comment) reused to split("\n") the whole source AND recompute their line
        result for EVERY finding -> O(findings x line_len), quadratic on a single-line minified
        bundle. Caching by source-object identity collapses that to O(n). Returns (lines, offsets)."""
        if source_content is not getattr(self, "_lc_src", None):
            lines = source_content.split("\n")
            offsets: list[int] = []
            off = 0
            for ln in lines:
                offsets.append(off)
                off += len(ln) + 1
            self._lc_src = source_content
            self._lc_lines = lines
            self._lc_offsets = offsets
            self._lc_signal: dict[int, ContextSignal | None] = {}
            self._lc_comments: tuple[list[int], list[int]] | None = None
        return self._lc_lines, self._lc_offsets

    def _is_known_provider_secret(self, finding: Finding) -> bool:
        """A finding that matched a NAMED provider pattern (aws_access_key, github_pat,
        stripe_secret_key, private_key, jwt_token, ...) rather than a low-structure heuristic
        (assignment-context GENERIC_PATTERNS or the Shannon-entropy path). Provider matches are
        high-signal credentials that context heuristics must not hard-drop (DQ-C01 / INV-02).

        Generic/heuristic types keep their existing drop-on-FP behavior (they are the noise the
        filter is designed for); only named-provider matches are protected from the hard drop."""
        if "entropy" in (finding.tags or []):
            return False
        # A context override (e.g. _session_context_override) may reclassify a structural provider
        # match (jwt_token/...) to a generic value_type (session_token); the ORIGINAL matched
        # provider pattern is preserved in metadata, so prefer it to avoid hard-dropping a real
        # structural credential on a session/cookie line (INV-02).
        vt = (finding.metadata or {}).get("matched_pattern_type") or finding.value_type or ""
        return vt not in _GENERIC_SECRET_VALUE_TYPES

    @staticmethod
    def _is_self_identifying_provider_value(finding: Finding) -> bool:
        """A non-placeholder, non-documentation value of a self-identifying provider format."""
        tags = finding.tags or []
        metadata = finding.metadata or {}
        if (
            "entropy" in tags
            or "documentation_example" in tags
            or metadata.get("documentation_example") is True
        ):
            return False
        value_type = metadata.get("matched_pattern_type") or finding.value_type or ""
        if value_type not in _SELF_IDENTIFYING_PROVIDER_TYPES:
            return False
        value = (finding.extracted_value or "").casefold()
        if len(value) < 12:
            return False
        password = (
            ContextFilter._connection_url_password(value)
            if value_type in _CONNECTION_URL_PROVIDER_TYPES
            else None
        )
        if password is not None:
            if ContextFilter._is_placeholder_password(password):
                return False
        elif any(marker in value for marker in _PROVIDER_PLACEHOLDER_MARKERS):
            return False
        # A padding tail (``AKIA0000000000000000``, ``...XXXXXXXXXXXX``) marks a placeholder.
        return len(set(value[-12:])) > 2

    @staticmethod
    def _connection_url_password(value: str) -> str | None:
        """Password component of ``scheme://user:password@host...`` (first ``@``, as matched)."""
        scheme_end = value.find("://")
        if scheme_end < 0:
            return None
        authority_start = scheme_end + 3
        at = value.find("@", authority_start, authority_start + _MAX_CONNECTION_URL_USERINFO + 1)
        if at < 0:
            return None
        _user, colon, password = value[authority_start:at].partition(":")
        return password if colon and password else None

    @staticmethod
    def _is_placeholder_password(password: str) -> bool:
        """Template/mask syntax, a ``your_...`` prompt, or placeholder/field words only."""
        if any(marker in password for marker in _PASSWORD_PLACEHOLDER_SYNTAX_MARKERS):
            return True
        if password.startswith(_PASSWORD_PLACEHOLDER_PREFIXES):
            return True
        if not any(word in password for word in _PASSWORD_PLACEHOLDER_WORDS):
            return False
        remainder = password
        for word in (*_PASSWORD_PLACEHOLDER_WORDS, *_PASSWORD_FIELD_WORDS):
            remainder = remainder.replace(word, " ")
        return not any(character.isalpha() for character in remainder)

    def _suppress_but_keep(self, finding: Finding, signals: list[ContextSignal]) -> None:
        """Demote (never drop) a context-suppressed known-provider secret: LOW confidence + a tag +
        an auditable reason, preserving the occurrence for triage (DQ-C01)."""
        finding.confidence = Confidence.LOW
        if "context-suppressed" not in finding.tags:
            finding.tags.append("context-suppressed")
        reasons = [s.reason for s in signals if s.is_false_positive and s.reason]
        finding.metadata["suppression_reason"] = "; ".join(reasons) or "context false-positive"

    # Line caches of the file being filtered (`_ensure_line_cache`). They hold the file's whole
    # source and its lines, so they are forgotten when `filter_findings` begins and ends (R4 S-1).
    _PER_FILE_STATE: tuple[str, ...] = (
        "_lc_src", "_lc_lines", "_lc_offsets", "_lc_signal", "_lc_comments",
    )

    def _forget_previous_file(self) -> None:
        """Remove the per-file line caches; the containers themselves are never mutated."""
        state = object.__getattribute__(self, "__dict__")
        for name in ContextFilter._PER_FILE_STATE:
            if name in state:
                object.__delattr__(self, name)

    def filter_findings(
        self,
        findings: list[Finding],
        ir: IntermediateRepresentation | None = None,
        source_content: str = "",
        file_url: str = "",
        analysis_metadata: dict[str, Any] | None = None,
        analysis_file_hash: str | None = None,
        trusted_endpoint_finding_authorities: Mapping[
            int, TrustedEndpointFindingAuthority
        ]
        | None = None,
        trusted_route_finding_authorities: Mapping[int, TrustedRouteFindingAuthority] | None = None,
        analysis_context: AnalysisContext | None = None,
    ) -> list[Finding]:
        """Filter one file's findings (see ``_filter_file_findings``).

        Nothing reads the line caches after the call, so the file's source is not kept alive
        while the next file is analysed (R4 S-1).
        """
        ContextFilter._forget_previous_file(self)
        try:
            return self._filter_file_findings(
                findings,
                ir=ir,
                source_content=source_content,
                file_url=file_url,
                analysis_metadata=analysis_metadata,
                analysis_file_hash=analysis_file_hash,
                trusted_endpoint_finding_authorities=trusted_endpoint_finding_authorities,
                trusted_route_finding_authorities=trusted_route_finding_authorities,
                analysis_context=analysis_context,
            )
        finally:
            ContextFilter._forget_previous_file(self)

    def _filter_file_findings(
        self,
        findings: list[Finding],
        ir: IntermediateRepresentation | None = None,
        source_content: str = "",
        file_url: str = "",
        analysis_metadata: dict[str, Any] | None = None,
        analysis_file_hash: str | None = None,
        trusted_endpoint_finding_authorities: Mapping[
            int, TrustedEndpointFindingAuthority
        ]
        | None = None,
        trusted_route_finding_authorities: Mapping[int, TrustedRouteFindingAuthority] | None = None,
        analysis_context: AnalysisContext | None = None,
    ) -> list[Finding]:
        """
        Filter findings to reduce false positives.

        Args:
            findings: List of findings to filter
            ir: Optional IR for context analysis
            source_content: Source code content
            file_url: File URL for test file detection
            analysis_metadata: Optional bounded incompleteness telemetry sink
            analysis_file_hash: AnalysisContext file hash used for occurrence authority
            trusted_endpoint_finding_authorities: Ephemeral snapshots of actual endpoint results
            trusted_route_finding_authorities: Ephemeral engine snapshots of actual route results
            analysis_context: Original rule context used to reuse static-authority analysis

        Returns:
            Filtered list of findings
        """
        filtered = []
        seen_values: dict[tuple[object, ...], Finding] = {}

        # Check if this is a test/mock file (every location of byte-identical content, S-4; the
        # location's path only, R3-04)
        test_context_reason = self._test_context_reason(file_url, analysis_metadata)
        is_test_file = test_context_reason is not None

        # FP-reduction pre-pass: resolved endpoint paths, used to drop redundant api_path fragments.
        endpoint_paths = self._endpoint_paths(findings, file_url=file_url)
        semantic_filter_decisions = semantic_context_filter_decisions(
            findings,
            ir=ir,
            source_content=source_content,
            analysis_file_hash=analysis_file_hash,
            analysis_metadata=analysis_metadata,
            trusted_endpoint_finding_authorities=trusted_endpoint_finding_authorities,
            trusted_route_finding_authorities=trusted_route_finding_authorities,
            analysis_context=analysis_context,
        )
        route_inventory_component_config_ids = (
            semantic_filter_decisions.route_component_config_finding_ids
        )
        semantic_decisions = semantic_filter_decisions.secret_occurrence_decisions
        source_contexts = (
            credential_source_context(findings, ir, analysis_context)
            if ir is not None and analysis_context is not None
            else {}
        )

        for finding in findings:
            category = finding.category

            # ENDPOINT: drop only api_path fragments already covered by a resolved endpoint.
            if category == Category.ENDPOINT:
                if (
                    finding.rule_id == "endpoint-detector"
                    and finding.id in route_inventory_component_config_ids
                ):
                    continue
                if finding.value_type == "api_path" and self._is_redundant_api_path(
                    finding, endpoint_paths
                ):
                    continue  # redundant (the endpoint keeps the path) -> zero detection loss
                filtered.append(finding)
                continue

            # A word elsewhere on a minified line is not occurrence-level evidence
            # that this executable literal belongs to documentation or an example.
            if category in (Category.DOMAIN, Category.DEBUG):
                filtered.append(finding)
                continue

            # FLAG / other non-secret categories: unchanged.
            if category != Category.SECRET:
                filtered.append(finding)
                continue

            source_context = source_contexts.get(finding.id)
            if source_context:
                finding.metadata["source_context"] = list(source_context)
                if "entropy-no-context" in finding.tags:
                    finding.tags = [tag for tag in finding.tags if tag != "entropy-no-context"]
                    finding.tags.append("entropy-context-unverified")
                    finding.metadata["downgrade_reason"] = "credential_context_validity_unverified"
            if finding.id in semantic_decisions.suppressed_finding_ids and not source_context:
                continue
            semantic_secret_protected = bool(source_context) or finding.id in semantic_decisions.protected_finding_ids

            # A format-validated provider secret keeps its confidence in a test/mock location: the
            # path heuristic lowers its severity instead (``_mark_test_context``), so no configured
            # confidence threshold can drop it (INV-02, R3-04).
            known_provider = self._is_known_provider_secret(finding)
            signals = self._analyze_context(
                finding, ir, source_content, is_test_file and not known_provider,
            )
            if test_context_reason is not None:
                self._mark_test_context(
                    finding, test_context_reason, demote_severity=known_provider,
                )

            # Check for strong FP signals
            is_fp = any(s.is_false_positive for s in signals)
            if is_fp:
                if known_provider:
                    # DQ-C01: a KNOWN-provider credential (matched a NAMED provider pattern, not the
                    # generic Shannon-entropy path) must NEVER be hard-dropped on variable-name /
                    # comment / example-line context -- that silently deletes a real, exposed
                    # credential (doc 07 line 246). Demote to LOW + tag + auditable reason and KEEP it
                    # (occurrence + context preserved) instead of dropping. Only unvalidated
                    # generic-entropy candidates remain eligible for the hard drop.
                    self._suppress_but_keep(finding, signals)
                elif not semantic_secret_protected:
                    continue

            # Deduplicate only competing classifications of the SAME occurrence.  Value-only
            # deduplication erased repeated exposures on later lines and let the first occurrence's
            # context decide the entire file.
            value_key = self._secret_occurrence_key(finding)
            if value_key in seen_values:
                existing = seen_values[value_key]
                # Keep the more severe finding (higher order = more severe)
                finding_order = _SEVERITY_ORDER.get(finding.severity, 0)
                existing_order = _SEVERITY_ORDER.get(existing.severity, 0)
                # If same severity, prefer higher confidence
                if finding_order > existing_order or (
                    finding_order == existing_order
                    and _CONFIDENCE_ORDER.get(finding.confidence, 0)
                    > _CONFIDENCE_ORDER.get(existing.confidence, 0)
                ):
                    filtered.remove(existing)
                    self._apply_confidence_adjustment(finding, signals)
                    seen_values[value_key] = finding
                    filtered.append(finding)
                continue

            # Adjust confidence based on signals
            self._apply_confidence_adjustment(finding, signals)

            seen_values[value_key] = finding
            filtered.append(finding)

        self._annotate_source_locations(filtered, file_url, self._source_aliases(analysis_metadata))
        return filtered

    @staticmethod
    def _secret_occurrence_key(finding: Finding) -> tuple[object, ...]:
        base: tuple[object, ...] = (
            finding.extracted_value,
            finding.rule_id,
            finding.evidence.file_url,
            finding.evidence.line,
            finding.evidence.column,
        )
        metadata = finding.metadata or {}
        tags = set(finding.tags)
        transform = metadata.get("static_transform")
        transform_tag = _TRANSFORM_TAGS.get(transform) if isinstance(transform, str) else None
        if transform_tag is None or "encoded-source" not in tags or transform_tag not in tags:
            return base
        start = metadata.get("transformed_match_start")
        end = metadata.get("transformed_match_end")
        decoded_length = metadata.get("decoded_value_length")
        if (
            type(start) is not int
            or type(end) is not int
            or type(decoded_length) is not int
            or not (0 <= start < end <= decoded_length <= _MAX_TRANSFORMED_DECODED_LENGTH)
        ):
            return base
        if "matched_pattern_type" in metadata:
            match_type = metadata["matched_pattern_type"]
            if isinstance(match_type, str) and match_type and len(match_type) <= 128:
                return (*base, "atob-provider-span-v1", match_type, start, end)
            return base
        match_length = metadata.get("decoded_match_length")
        match_sha256 = metadata.get("decoded_match_sha256")
        if (
            finding.rule_id != "secret-detector"
            or finding.category is not Category.SECRET
            or finding.value_type != "potential_secret"
            or "entropy" not in tags
            or type(match_length) is not int
            or match_length != end - start
            or not isinstance(match_sha256, str)
            or _SHA256_HEX.fullmatch(match_sha256) is None
        ):
            return base
        return (*base, "atob-entropy-span-v1", finding.value_type, start, end)

    def _analyze_context(
        self,
        finding: Finding,
        ir: IntermediateRepresentation | None,
        source_content: str,
        is_test_file: bool,
    ) -> list[ContextSignal]:
        """Analyze context around a finding."""
        signals = []

        # Test file -> lower confidence
        if is_test_file:
            signals.append(
                ContextSignal(
                    name="test_file",
                    is_false_positive=False,
                    confidence_adjustment=-0.5,
                    reason="Finding is in a test/mock file",
                )
            )

        # Check variable name context
        var_signal = self._check_variable_context(finding, ir, source_content)
        if var_signal:
            signals.append(var_signal)

        # Check value pattern (non-secret structures)
        value_signal = self._check_value_pattern(finding.extracted_value)
        if value_signal:
            signals.append(value_signal)

        # Check surrounding line context
        line_signal = self._check_line_context(finding, source_content)
        if line_signal:
            signals.append(line_signal)

        return signals

    def _check_variable_context(
        self,
        finding: Finding,
        ir: IntermediateRepresentation | None,
        source_content: str,
    ) -> ContextSignal | None:
        """Check if the value is assigned to a non-secret variable."""
        if not source_content or not finding.evidence.snippet:
            return None

        snippet = finding.evidence.snippet
        value_lower = finding.extracted_value.lower()
        # SEC-02: a self-identifying provider value is not re-typed by its slot name
        # (``accessKeyId``/``id``/``defaultToken``); documentation/test-context names still apply.
        non_secret_names: frozenset[str] | set[str] = (
            self.DOCUMENTATION_CONTEXT_VAR_NAMES
            if self._is_self_identifying_provider_value(finding)
            else self.NON_SECRET_VAR_NAMES
        )

        # Look for assignment patterns: varName = "value" (anchor at closing quote)
        assign_pattern = re.compile(
            r'(?:const|let|var)\s+(\w+)\s*=\s*["\']' + re.escape(value_lower) + r'["\']',
            re.IGNORECASE,
        )
        match = assign_pattern.search(snippet)
        if match:
            var_name = match.group(1)
            # Check against non-secret variable names
            var_parts = {p.lower() for p in re.split(r"[_\-]|(?<=[a-z])(?=[A-Z])", var_name) if p}
            for ns_name in non_secret_names:
                if ns_name in var_parts:
                    return ContextSignal(
                        name="non_secret_variable",
                        is_false_positive=True,
                        confidence_adjustment=-1.0,
                        reason=f"Assigned to non-secret variable: {var_name}",
                    )

        # Check object key context: { someKey: "value" } (anchor at closing quote)
        key_pattern = re.compile(
            r'(?:^|[{,])\s*["\']?(\w+)["\']?\s*:\s*["\']' + re.escape(value_lower) + r'["\']',
            re.IGNORECASE | re.MULTILINE,
        )
        match = key_pattern.search(snippet)
        if match:
            key_name = match.group(1)
            key_parts = {p.lower() for p in re.split(r"[_\-]|(?<=[a-z])(?=[A-Z])", key_name) if p}
            for ns_name in non_secret_names:
                if ns_name in key_parts:
                    return ContextSignal(
                        name="non_secret_key",
                        is_false_positive=True,
                        confidence_adjustment=-1.0,
                        reason=f"Object key is non-secret type: {key_name}",
                    )

        return None

    def _check_value_pattern(
        self,
        value: str,
    ) -> ContextSignal | None:
        """Check if the value matches non-secret patterns."""
        for pattern in self._compiled_value_patterns:
            if pattern.match(value):
                # A URL normally isn't a secret, but a URL can CARRY one in its path (a webhook
                # token like /hooks/deploy/<TOKEN>) or userinfo -- treating that as a definite
                # non-secret would silently DROP a real hardcoded credential.
                if self._url_carries_credential(value):
                    continue
                return ContextSignal(
                    name="non_secret_pattern",
                    is_false_positive=True,
                    confidence_adjustment=-1.0,
                    reason=f"Value matches non-secret pattern: {pattern.pattern}",
                )
        return None

    @staticmethod
    def _url_carries_credential(value: str) -> bool:
        """True when a URL likely embeds a secret -- userinfo (user:pass@host) or a long,
        digit-bearing path segment (a webhook/token slug, not a plain word slug) -- so it must not
        be filtered away as a benign URL. Non-URL values return False (emails/hex/etc still drop)."""
        if not value.startswith(("http://", "https://", "//")):
            return False
        after_scheme = value.split("//", 1)[-1]
        authority = after_scheme.split("/", 1)[0]
        if "@" in authority:  # user:pass@host userinfo
            return True
        path = after_scheme.split("/", 1)[1] if "/" in after_scheme else ""
        for seg in path.split("?", 1)[0].split("#", 1)[0].split("/"):
            if len(seg) >= 16 and any(c.isdigit() for c in seg) and any(c.isalpha() for c in seg):
                return True
        return False

    def _check_line_context(
        self,
        finding: Finding,
        source_content: str,
    ) -> ContextSignal | None:
        """Check surrounding code for context clues."""
        if not source_content:
            return None

        lines, _ = self._ensure_line_cache(source_content)
        line_idx = finding.evidence.line - 1
        if line_idx < 0 or line_idx >= len(lines):
            return None

        # Memoize per line: this ran per SECRET finding and, on a single-line minified bundle,
        # re.search'd the whole source each time -> O(findings x line_len). The result is a pure
        # function of the source line (+ its block-comment membership).
        cached = self._lc_signal.get(line_idx, _UNSET)
        if cached is not _UNSET:
            return cached if isinstance(cached, ContextSignal) else None
        sig = self._compute_line_signal(source_content, lines[line_idx], line_idx)
        self._lc_signal[line_idx] = sig
        return sig

    def _compute_line_signal(
        self,
        source_content: str,
        raw_line: str,
        line_idx: int,
    ) -> ContextSignal | None:
        line = raw_line.strip()

        # Check if line is a comment
        if line.startswith("//") or line.startswith("*") or line.startswith("/*"):
            return ContextSignal(
                name="comment",
                is_false_positive=True,
                confidence_adjustment=-1.0,
                reason="Value appears in a comment",
            )
        if self._is_line_in_block_comment(source_content, line_idx):
            return ContextSignal(
                name="block_comment",
                is_false_positive=True,
                confidence_adjustment=-1.0,
                reason="Value appears in a block comment",
            )

        if _EXAMPLE_LINE_RE.search(line):
            return ContextSignal(
                name="example_line",
                is_false_positive=True,
                confidence_adjustment=-1.0,
                reason="Value appears in example/sample documentation context",
            )

        # Check for console.log/debug context (logged secrets = still a finding,
        # but if it's the FORMAT string, not the secret itself)
        if _CONSOLE_CALL_RE.match(line):
            # Check if the value IS the log message (not a leaked secret)
            if "example" in line.lower() or "test" in line.lower():
                return ContextSignal(
                    name="debug_example",
                    is_false_positive=True,
                    confidence_adjustment=-1.0,
                    reason="Value is in example/test logging",
                )

        return None

    def _is_line_in_block_comment(self, source_content: str, line_idx: int) -> bool:
        """Return True when the 0-based line index falls inside a block comment."""
        if line_idx < 0:
            return False

        lines, line_start_offsets = self._ensure_line_cache(source_content)
        if line_idx >= len(lines):
            return False

        target_start = line_start_offsets[line_idx]
        target_end = target_start + len(lines[line_idx])

        starts, ends = self._block_comments(source_content)
        # The comments are disjoint and in order: only the last one that starts at or before the
        # line can reach over it.
        index = bisect_right(starts, target_start) - 1
        return index >= 0 and ends[index] >= target_end

    def _block_comments(self, source_content: str) -> tuple[list[int], list[int]]:
        r"""Start and end offsets of the source's block comments, found once per file.

        Pairs /* ... */ with str.find (linear) instead of re.finditer(r"/\*[\s\S]*?\*/", ...):
        the regex is O(n^2) on a source with many unterminated `/*` (e.g. "/*a" repeated), because
        finditer re-scans to EOF from every `/*` start. Same match set (each `/*` binds to the next
        `*/`), on attacker-controlled source_content -- a ReDoS otherwise.
        """
        if self._lc_comments is None:
            starts: list[int] = []
            ends: list[int] = []
            start = source_content.find("/*")
            while start != -1:
                end = source_content.find("*/", start + 2)
                if end == -1:
                    break
                starts.append(start)
                ends.append(end + 2)
                start = source_content.find("/*", end + 2)
            self._lc_comments = starts, ends
        return self._lc_comments

    def _apply_confidence_adjustment(
        self,
        finding: Finding,
        signals: list[ContextSignal],
    ) -> None:
        """Adjust finding confidence based on signals."""
        # A context-suppressed known-provider secret (DQ-C01) stays LOW -- never re-upgraded by a
        # net-positive signal sum.
        if "context-suppressed" in (finding.tags or []):
            finding.confidence = Confidence.LOW
            return
        total_adjustment = sum(s.confidence_adjustment for s in signals)

        if total_adjustment < -0.3:
            finding.confidence = Confidence.LOW
        elif total_adjustment > 0.3:
            finding.confidence = Confidence.HIGH

    def _test_path_marker(self, location: str) -> str | None:
        """The test/mock marker (``/fixtures/``, ``.test.``) in the location's path, if any.

        Only the path is examined (``_location_path``): a staging host (``app.test.example.com``)
        or a query string never makes an asset test code (R3-04).
        """
        path = _location_path(location)
        for pattern in self._compiled_test_patterns:
            match = pattern.search(path)
            if match is not None:
                return match.group(0)
        return None

    def _is_test_file(self, file_url: str) -> bool:
        """Check if file is a test/mock file (judged on its path, see ``_test_path_marker``)."""
        return self._test_path_marker(file_url) is not None

    def _is_test_context(
        self,
        file_url: str,
        analysis_metadata: Mapping[str, Any] | None,
    ) -> bool:
        """Test/mock context judged on the strongest location of the analysed content (S-4).

        Byte-identical files are analysed once under one representative location; the others are
        recorded as aliases (``SOURCE_ALIAS_URLS_METADATA_KEY``). Content that also exists at a
        non-test location is production content, so it is test context only when the
        representative and every alias are test/mock paths. Independent of which location was
        collected first.
        """
        return self._test_context_reason(file_url, analysis_metadata) is not None

    def _test_context_reason(
        self,
        file_url: str,
        analysis_metadata: Mapping[str, Any] | None,
    ) -> str | None:
        """Auditable reason when the analysed content is test/mock code (S-4, R3-04), else None."""
        location = self._strongest_source_location(file_url, self._source_aliases(analysis_metadata))
        marker = self._test_path_marker(location)
        if marker is None:
            return None
        return f"Finding is in a test/mock file (path marker {marker!r})"

    @staticmethod
    def _mark_test_context(finding: Finding, reason: str, *, demote_severity: bool) -> None:
        """Tag a secret of test/mock code with its reason; demote a provider secret's severity.

        A format-validated provider secret keeps its confidence (so ``rules.min_confidence`` can
        never drop it because of a path heuristic) and loses one severity step instead, recorded in
        ``pre_demotion_severity`` (INV-02: demote, never drop). Other secrets keep the confidence
        demotion of the ``test_file`` signal; both carry the tag and reason. Idempotent.
        """
        if _TEST_CONTEXT_TAG in finding.tags:
            return
        metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
        finding.tags.append(_TEST_CONTEXT_TAG)
        metadata[_TEST_CONTEXT_REASON_KEY] = reason
        if demote_severity:
            lowered = _SEVERITY_ONE_STEP_DOWN.get(finding.severity)
            if lowered is not None:
                metadata.setdefault("pre_demotion_severity", finding.severity.value)
                finding.severity = lowered
        finding.metadata = metadata

    @staticmethod
    def _source_aliases(analysis_metadata: Mapping[str, Any] | None) -> tuple[str, ...]:
        """Validated alias locations recorded by the producer: bounded, distinct and sorted."""
        aliases = (
            analysis_metadata.get(SOURCE_ALIAS_URLS_METADATA_KEY)
            if isinstance(analysis_metadata, Mapping)
            else None
        )
        if not isinstance(aliases, (list, tuple)):
            return ()
        return tuple(
            sorted(
                {
                    alias
                    for alias in aliases[:MAX_SOURCE_ALIAS_URLS]
                    if isinstance(alias, str) and alias
                }
            )
        )

    def _strongest_source_location(self, file_url: str, aliases: tuple[str, ...]) -> str:
        """The analysed location unless it is a test/mock path and a non-test alias exists.

        ``aliases`` is sorted (``_source_aliases``), so the choice is the first non-test alias in
        that order: deterministic and independent of which copy was collected first.
        """
        if not self._is_test_file(file_url):
            return file_url
        return next((alias for alias in aliases if not self._is_test_file(alias)), file_url)

    def _annotate_source_locations(
        self,
        findings: list[Finding],
        file_url: str,
        aliases: tuple[str, ...],
    ) -> None:
        """Surface every location of byte-identical content on each finding (S-4 presentation).

        The finding keeps the analysed location as its evidence (line/column/hash/snippet are exact
        for every copy). Additive metadata names the strongest location a reader should triage
        (``strongest_content_location``), the alias count and a bounded sorted alias sample; the
        description says where the content also lives when the strongest location is not the
        evidence location. Idempotent.
        """
        if not aliases:
            return
        source_location = self._strongest_source_location(file_url, aliases)
        sample = list(aliases[:MAX_CONTENT_ALIAS_SAMPLE])
        for finding in findings:
            metadata = finding.metadata if isinstance(finding.metadata, dict) else {}
            metadata[STRONGEST_CONTENT_LOCATION_METADATA_KEY] = source_location
            metadata[CONTENT_ALIAS_URLS_METADATA_KEY] = list(sample)
            metadata[CONTENT_ALIAS_COUNT_METADATA_KEY] = len(aliases)
            finding.metadata = metadata
            if source_location != file_url:
                note = (
                    f"Identical content is also at {source_location} (analysed once as "
                    f"{file_url}; {len(aliases)} other location(s))."
                )
                base = (finding.description or "").rstrip()
                if note not in base:
                    separator = "" if not base or base.endswith((".", "!", "?")) else "."
                    finding.description = f"{base}{separator} {note}".lstrip()
