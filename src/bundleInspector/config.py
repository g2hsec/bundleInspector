"""
Configuration management for BundleInspector.

Provides configuration classes for all aspects of the tool.
"""

from __future__ import annotations

import math
from collections.abc import Collection, Mapping
from enum import Enum
from pathlib import Path
from typing import Annotated, Any, Literal, TypeAlias, get_args

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
)

from bundleInspector.core.source_limits import SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
from bundleInspector.storage.identifiers import validate_portable_component
from bundleInspector.utils.yaml_loader import load_yaml


class StrictConfigModel(BaseModel):
    """Fail-closed base for user-controlled configuration."""

    model_config = ConfigDict(extra="forbid", validate_assignment=True)


_AUTH_CONTROL_CHARACTERS = frozenset({"\r", "\n", "\x00"})


def _validate_cookie_mapping(values: dict[str, str]) -> dict[str, str]:
    for name, value in values.items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Empty cookie name is not allowed")
        if not isinstance(value, str):
            raise ValueError(f"Cookie value for {name!r} must be a string")
        if any(character in name for character in _AUTH_CONTROL_CHARACTERS):
            raise ValueError(f"Invalid characters in cookie name: {name!r}")
        if any(character in value for character in _AUTH_CONTROL_CHARACTERS):
            raise ValueError(f"Invalid characters in cookie value for '{name}'")
        if ";" in name or ";" in value:
            # `;` separates cookies and is never part of one: such a "cookie" is several cookies
            # in one entry, which a browser refuses (the whole headless crawl failed on it).
            raise ValueError(
                f"Cookie {name!r} contains ';': give each cookie separately "
                "(-c a=1 -c b=2, or one `cookies:` entry each)"
            )
    return values


def _cookie_header_pairs(headers: Mapping[str, str]) -> dict[str, str]:
    """The ``name=value`` pairs of a ``Cookie`` header among ``headers`` (any letter case).

    Read as a server reads the header: pairs are separated by ``;``, the first ``=`` ends the
    name, a pair without a name or without ``=`` carries no cookie, and the first of two pairs
    sharing a name is the one that counts.
    """
    pairs: dict[str, str] = {}
    for header_name, header_value in headers.items():
        if header_name.strip().lower() != "cookie":
            continue
        for pair in header_value.split(";"):
            name, separator, value = pair.partition("=")
            name = name.strip()
            if separator and name:
                pairs.setdefault(name, value.strip())
    return pairs


def _validate_header_mapping(
    values: dict[str, str],
    *,
    reject_transport_controlled: bool = True,
) -> dict[str, str]:
    for name, value in values.items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Empty header name is not allowed")
        if not isinstance(value, str):
            raise ValueError(f"Header value for {name!r} must be a string")
        if any(character in name for character in _AUTH_CONTROL_CHARACTERS):
            raise ValueError(f"Invalid characters in header name: {name!r}")
        if any(character in value for character in _AUTH_CONTROL_CHARACTERS):
            raise ValueError(f"Invalid characters in header value for '{name}'")
        if (
            reject_transport_controlled
            and name.strip().lower() in {"host", "content-length", "transfer-encoding"}
        ):
            raise ValueError(f"Transport-controlled header is not allowed: {name!r}")
    return values


def _validate_bearer_token(value: str | None) -> str | None:
    if value and any(character in value for character in _AUTH_CONTROL_CHARACTERS):
        raise ValueError("Invalid characters in bearer token")
    return value


def _validate_basic_auth(value: tuple[str, str] | None) -> tuple[str, str] | None:
    if value and any(
        character in part
        for part in value
        for character in _AUTH_CONTROL_CHARACTERS
    ):
        raise ValueError("Invalid characters in basic auth credentials")
    return value


_ROUTE_PLACEHOLDER_CHARACTERS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~-"
)
# Options serialized only when non-default (see `_omit_default_valued_fields`).
_SPARSE_CRAWLER_OPTIONS = frozenset(
    {
        "route_param_placeholder", "probe_chunk_directories", "excluded_page_hosts",
        "first_party_unbounded",
    }
)
# Options a run derives for itself; a user configuration file must not set them.
_INTERNAL_CRAWLER_OPTIONS = frozenset({"excluded_page_hosts"})
# The most domain patterns one scope list may hold; `ScopePolicy.MAX_PATTERNS` compiles this many.
MAX_SCOPE_PATTERNS = 100
# `host[:port]` of an excluded page host: an IDNA/ASCII hostname or a bracketed IPv6 literal.
_PAGE_HOST_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-_:[]")
_SPARSE_PARSER_OPTIONS = frozenset({
    "probe_sourcemaps", "analysis_worker_timeout_per_mib", "local_base_url",
    "first_party_analysis_timeout_ceiling",
})
_SPARSE_AUTH_OPTIONS = frozenset({"per_origin", "share_across_targets"})


def origin_key(origin: tuple[str, str, int]) -> str:
    """Render a normalized origin tuple as the canonical ``auth.per_origin`` key.

    The default port is left implicit so the key a user writes by hand
    (``https://app.example.com``) matches the one derived from a request URL.
    """
    scheme, host, port = origin
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{host}" if port == default else f"{scheme}://{host}:{port}"


def _omit_default_valued_fields(model: BaseModel, data: Any, names: frozenset[str]) -> Any:
    """Serialize the named options only when they differ from their defaults.

    The serialized configuration is a pinned contract: resume/performance fingerprints, the
    parse-cache identity and the release-evidence "resolved configuration" all hash or compare
    the exact key set of ``Config.to_dict()``. Collection options added after that contract was
    frozen therefore keep the default document byte-identical and appear only when a user
    actually changes them. Validation, attribute access and YAML/JSON loading are unaffected.
    """
    if isinstance(data, dict):
        fields = type(model).model_fields
        for name in names:
            if name not in data:
                continue
            field = fields[name]
            # A field declared with ``default_factory`` has no ``default``; compare against a
            # freshly built one so a container option can be sparse too.
            default = field.default_factory() if field.default_factory is not None else field.default  # type: ignore[call-arg]
            if getattr(model, name) == default:
                del data[name]
    return data


class ThirdPartyPolicy(str, Enum):
    """Policy for handling third-party JS."""
    ANALYZE = "analyze"      # Analyze and include in findings
    SKIP = "skip"           # Skip entirely
    TAG_ONLY = "tag_only"   # Analyze but tag as third-party


class OutputFormat(str, Enum):
    """Output report format. ``html`` renders the self-contained enterprise dashboard (the default)."""
    JSON = "json"
    HTML = "html"
    SARIF = "sarif"


class LogLevel(str, Enum):
    """Logging level."""
    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


# =============================================================================
# Scope Configuration
# =============================================================================

class ScopeConfig(StrictConfigModel):
    """Scope policy configuration."""
    # Domain rules
    allowed_domains: list[str] = Field(default_factory=list)
    denied_domains: list[str] = Field(default_factory=list)
    include_subdomains: bool = True

    # Path rules
    allowed_paths: list[str] = Field(default_factory=list)
    denied_paths: list[str] = Field(default_factory=list)

    # Third-party handling
    third_party_policy: ThirdPartyPolicy = ThirdPartyPolicy.TAG_ONLY

    # CDN patterns (common JS CDNs)
    cdn_patterns: list[str] = Field(default_factory=lambda: [
        "cdn.jsdelivr.net", "*.cdn.jsdelivr.net",
        "cdnjs.cloudflare.com", "*.cdnjs.cloudflare.com",
        "unpkg.com", "*.unpkg.com",
        "googleapis.com", "*.googleapis.com",
        "gstatic.com", "*.gstatic.com",
        "cloudflare.com", "*.cloudflare.com",
        "bootstrapcdn.com", "*.bootstrapcdn.com",
        "jquery.com", "*.jquery.com",
    ])

    @field_validator("allowed_domains", "denied_domains", "cdn_patterns")
    @classmethod
    def _validate_domain_patterns(cls, values: list[str], info: Any) -> list[str]:
        if len(values) > MAX_SCOPE_PATTERNS:
            raise ValueError(
                f"{info.field_name} supports at most {MAX_SCOPE_PATTERNS} patterns"
            )
        for value in values:
            if not isinstance(value, str) or not value or len(value) > 256:
                raise ValueError(f"invalid domain pattern in {info.field_name}")
            if value.count("*") > 2:
                raise ValueError(f"domain pattern has too many wildcards: {value!r}")
        return values

    def add_seed_domain(self, url: str) -> None:
        """Add domain from seed URL to allowed list.

        The list is extended in place (the field validator does not run), so the pattern limit
        is enforced here: a seed whose patterns would push ``allowed_domains`` past
        ``MAX_SCOPE_PATTERNS`` raises ``ValueError`` and adds nothing. ``ScopePolicy`` compiles
        only that many patterns, so letting the list grow would silently drop later seeds'
        domains from scope and from first-party status.
        """
        from urllib.parse import urlparse
        parsed = urlparse(url)
        # Use hostname (without port) for domain matching, but also add
        # the full netloc (with port) so URLs with ports match too
        domain = parsed.hostname or parsed.netloc
        additions: list[str] = []
        if domain:
            # Always add wildcard for subdomains (even if exact domain already present)
            if self.include_subdomains:
                additions.append(f"*.{domain}")
            additions.append(domain)
        # Always check and add netloc with port if different (even if hostname already added)
        netloc = parsed.netloc.lower() if parsed.netloc else ""
        if netloc and netloc != domain:
            additions.append(netloc)
        new = [
            pattern
            for pattern in dict.fromkeys(additions)
            if pattern not in self.allowed_domains
        ]
        if len(self.allowed_domains) + len(new) > MAX_SCOPE_PATTERNS:
            raise ValueError(
                f"scope.allowed_domains would exceed {MAX_SCOPE_PATTERNS} patterns when adding "
                f"the seed domain {domain or netloc!r}; scan the sites as separate targets "
                "(--target-mode origin) or reduce --scope patterns"
            )
        self.allowed_domains.extend(new)


# =============================================================================
# Authentication Configuration
# =============================================================================

class CredentialSet(StrictConfigModel):
    """One site's credentials: the cookie jar, custom headers and a bearer / basic token.

    Shared by the run-wide :class:`AuthConfig` and by each entry of its ``per_origin`` map so a
    per-origin credential set is validated exactly like a run-wide one.
    """
    # Cookies
    cookies: dict[str, str] = Field(default_factory=dict)

    # Headers
    headers: dict[str, str] = Field(default_factory=dict)

    # Bearer token
    bearer_token: str | None = None

    # Basic auth
    basic_auth: tuple[str, str] | None = None

    @field_validator("cookies")
    @classmethod
    def validate_cookies(cls, values: dict[str, str]) -> dict[str, str]:
        """Reject cookie injection before construction or assignment commits."""
        return _validate_cookie_mapping(values)

    @field_validator("headers")
    @classmethod
    def validate_headers(cls, values: dict[str, str]) -> dict[str, str]:
        """Reject header injection before construction or assignment commits."""
        return _validate_header_mapping(values)

    @field_validator("bearer_token")
    @classmethod
    def validate_bearer_token(cls, value: str | None) -> str | None:
        return _validate_bearer_token(value)

    @field_validator("basic_auth")
    @classmethod
    def validate_basic_auth(cls, value: tuple[str, str] | None) -> tuple[str, str] | None:
        return _validate_basic_auth(value)

    def get_auth_headers(self) -> dict[str, str]:
        """Get all authentication headers."""
        # Pydantic validates field replacement, but callers can still mutate the two dictionaries
        # in place. Revalidate at the shared transport-preparation boundary so that cannot turn
        # into a request-smuggling/header-injection path.
        _validate_cookie_mapping(self.cookies)
        # Transport-controlled names are rejected on normal construction/assignment. If an
        # unsafe model or in-place mutation bypasses that boundary, the origin-bound transport
        # filter still removes those names; keep this shared check focused on injection controls.
        _validate_header_mapping(self.headers, reject_transport_controlled=False)
        _validate_bearer_token(self.bearer_token)
        _validate_basic_auth(self.basic_auth)
        headers = dict(self.headers)

        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        elif self.basic_auth:
            import base64
            credentials = base64.b64encode(
                f"{self.basic_auth[0]}:{self.basic_auth[1]}".encode()
            ).decode()
            headers["Authorization"] = f"Basic {credentials}"

        return headers

    def request_cookies(self) -> dict[str, str]:
        """The cookie jar a request of this set carries.

        A ``Cookie`` header among ``headers`` is a session copied whole from a browser or a
        proxy (``-H "Cookie: a=1; b=2"``): its pairs join ``cookies``, and ``cookies`` win for a
        name given in both. Every lane builds its one ``Cookie`` header, or the browser context's
        jar, from this mapping and never sends a configured ``Cookie`` header verbatim.
        """
        jar = _cookie_header_pairs(self.headers)
        jar.update(self.cookies)
        return _validate_cookie_mapping(jar)

    def is_empty(self) -> bool:
        """True when this set carries nothing that could authenticate a request."""
        return not (self.cookies or self.headers or self.bearer_token or self.basic_auth)


class AuthConfig(CredentialSet):
    """Run-wide credentials, plus an optional credential set per target origin.

    The flat fields inherited from :class:`CredentialSet` describe a single site. ``per_origin``
    binds a distinct credential set to each origin so one run can collect several authenticated
    sites without a credential ever crossing between them; see :meth:`credentials_for`.
    """

    # Credentials bound to one exact origin each, keyed by ``scheme://host[:port]``. The key is
    # normalized on validation, so ``HTTPS://Example.test:443`` and ``https://example.test`` are
    # the same entry and a duplicate is rejected rather than silently shadowed.
    per_origin: dict[str, CredentialSet] = Field(default_factory=dict)

    # Opt in to sending the flat credentials to every seed origin of a multi-target run. Off by
    # default: one cookie jar is normally valid for one site, and broadcasting it hands each site
    # the others' session. Set it only for credentials that genuinely span the targets, such as a
    # single SSO cookie, and the run's resolved configuration will record that it was used.
    share_across_targets: bool = False

    @field_validator("per_origin")
    @classmethod
    def validate_per_origin(cls, values: dict[str, CredentialSet]) -> dict[str, CredentialSet]:
        """Normalize each origin key and reject anything that is not an exact http(s) origin."""
        from bundleInspector.core.safe_http import normalized_origin

        if len(values) > 256:
            raise ValueError("auth.per_origin supports at most 256 origins")
        normalized: dict[str, CredentialSet] = {}
        for key, credentials in values.items():
            if not isinstance(key, str) or not key.strip():
                raise ValueError("auth.per_origin keys must be non-empty origin strings")
            origin = normalized_origin(key if "//" in key else f"https://{key}")
            if origin is None:
                raise ValueError(
                    f"auth.per_origin key is not an http(s) origin: {key!r} "
                    "(expected e.g. 'https://app.example.com')"
                )
            canonical = origin_key(origin)
            if canonical in normalized:
                raise ValueError(f"duplicate auth.per_origin origin: {canonical}")
            normalized[canonical] = credentials
        return normalized

    @model_serializer(mode="wrap")
    def _serialize_pinned_shape(self, handler: SerializerFunctionWrapHandler) -> Any:
        return _omit_default_valued_fields(self, handler(self), _SPARSE_AUTH_OPTIONS)

    def credentials_for(
        self,
        origin: tuple[str, str, int],
        *,
        fallback_origins: Collection[tuple[str, str, int]] = (),
    ) -> CredentialSet | None:
        """The credential set to apply to ``origin``, or ``None`` to send nothing.

        An exact ``per_origin`` entry wins outright and is never merged with the flat fields:
        ``auth.*`` values are credentials, and merging them is precisely how one site's header
        reaches another. The flat fields are used only for an origin in ``fallback_origins``,
        which the caller populates with the origins those credentials were established for.
        """
        entry = self.per_origin.get(origin_key(origin))
        if entry is not None:
            return entry
        if origin in fallback_origins and not CredentialSet.is_empty(self):
            return self
        return None

    def collector_credentials_for(
        self,
        origin: tuple[str, str, int],
        *,
        flat_origins: Collection[tuple[str, str, int]] | None = None,
    ) -> CredentialSet | None:
        """Resolve one origin's credentials for a collector lane.

        A collector visits one target origin at a time, so it needs the same per-origin resolution
        the request path performs -- otherwise a run configured with ``per_origin`` credentials
        crawls every site unauthenticated, because the flat fields it reads instead are empty.

        ``flat_origins=None`` means the caller has not scoped the run-wide flat credentials, so
        they apply to this origin exactly as they always have. A caller that passes the run's scope
        gets the same withholding :meth:`credentials_for` performs on the request path.
        """
        return self.credentials_for(
            origin,
            fallback_origins=frozenset({origin}) if flat_origins is None else flat_origins,
        )


# =============================================================================
# Crawler Configuration
# =============================================================================

class CrawlerConfig(StrictConfigModel):
    """Crawler configuration."""
    # Crawling behavior
    max_depth: int = 3
    # `None` lifts the bound; the numeric defaults are unchanged. `0` cannot mean "no limit" for
    # these: `max_pages = 0` already stops the crawl at once (the guard is `visited >= max_pages`)
    # and `max_route_exploration <= 0` already means route exploration is off. Use the
    # `admits_*` helpers below rather than comparing these fields directly.
    max_pages: int | None = 100
    max_js_files: int | None = 1000

    # Rate limiting
    rate_limit: float = 1.0  # Seconds between requests
    max_concurrent: int = 10

    # Timeouts
    request_timeout: float = 30.0
    page_timeout: float = 60.0
    # Optional shared budget for the wait strategies within one navigation retry.
    # None preserves legacy per-strategy timeouts, including page_timeout=0.
    navigation_attempt_timeout: float | None = Field(
        default=None, gt=0, allow_inf_nan=False, strict=True,
    )
    # Explicit async cleanup budget; None keeps the existing derived timeout.
    cleanup_timeout_s: float | None = Field(
        default=None, gt=0, le=10, allow_inf_nan=False, strict=True,
    )

    # Redirect limits (security)
    max_redirects: int = 10  # Prevent redirect loops/attacks
    follow_redirects: bool = True

    # Headless browser
    use_headless: bool = True
    headless_wait_time: float = 2.0  # Wait after page load
    explore_routes: bool = True
    max_route_exploration: int | None = 20
    # Route exploration also visits client routes found in the collected bundles (router
    # records, Next.js page keys). A parameterized route (`/reports/:id`, `/users/[id]`) is
    # skipped unless this single path segment is configured to stand in for every parameter.
    route_param_placeholder: str | None = None

    # Manifest phase: besides the fixed build-manifest paths, request the conventional chunk
    # directories (`/static/js/`, `/assets/`, ...) hoping for a directory listing. These are
    # blind probes; disable them to send fewer speculative requests.
    probe_chunk_directories: bool = True

    # Internal to a multi-target run: the page hosts (``host[:port]``, the port only when it is
    # not the scheme's default) of the *other* targets. Static and headless page-link following
    # does not enter them, so one target's crawl never collects another target's pages. Script
    # loading is not affected. A user configuration file cannot set it (`Config.from_file`).
    excluded_page_hosts: list[str] = Field(default_factory=list)

    # Interactive UI exploration: clicking buttons/tabs/role elements to trigger lazy-loaded
    # JS chunks. OFF by default -- such clicks are the highest-risk way to drive the app to
    # issue its own state-changing requests (form submits, deletes, purchases). Route-link
    # exploration (explore_routes) stays on but is covered by the same guard below.
    interactive_clicking: bool = False
    # Session guard: while the tool is actively driving the UI (route-link + interactive
    # clicks), block any non-idempotent (POST/PUT/PATCH/DELETE) request it induces instead of
    # sending it to the target. The attempt is recorded separately from dispatched and
    # response-observed requests; a wired confirmation handler is asked first (pause-and-confirm)
    # and the request proceeds only if approved. Default ON. Service workers are blocked while
    # this is on so no request bypasses the guard. Disable only on a target you own and intend to
    # mutate.
    block_state_changing_requests: bool = True

    # Retry
    max_retries: int = 3
    retry_delay: float = 1.0

    # User agent
    user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    )

    # File limits. `max_file_size` bounds third-party and out-of-scope bodies; a first-party, in-scope
    # body is bounded only by the storage ceiling while `first_party_unbounded` is on.
    max_file_size: int = 10 * 1024 * 1024  # 10MB

    # F-05: collect first-party, in-scope URLs (`ScopePolicy.is_allowed` and `is_first_party`)
    # without the redirect-count, body-size and request-spacing limits. Redirect loops, the
    # 20-hop browser ceiling, timeouts, server-directed retries and `max_concurrent` still apply.
    # `false` (CLI `--bounded-first-party`) reproduces the bounded behaviour exactly.
    first_party_unbounded: bool = True

    @model_serializer(mode="wrap")
    def _serialize_pinned_shape(self, handler: SerializerFunctionWrapHandler) -> Any:
        return _omit_default_valued_fields(self, handler(self), _SPARSE_CRAWLER_OPTIONS)

    @field_validator("route_param_placeholder")
    @classmethod
    def _validate_route_param_placeholder(cls, value: str | None) -> str | None:
        """Fail closed: the placeholder is substituted verbatim into navigated paths."""
        if value is None:
            return None
        if (
            not 1 <= len(value) <= 64
            or value in {".", ".."}
            or any(char not in _ROUTE_PLACEHOLDER_CHARACTERS for char in value)
        ):
            raise ValueError(
                "route_param_placeholder must be null or one path segment of 1-64 characters "
                "from [A-Za-z0-9._~-]"
            )
        return value

    @field_validator("excluded_page_hosts")
    @classmethod
    def _validate_excluded_page_hosts(cls, values: list[str]) -> list[str]:
        """Normalize to sorted lowercase ``host[:port]`` entries; reject anything URL-like."""
        normalized: set[str] = set()
        for value in values:
            if not isinstance(value, str):
                raise ValueError("excluded_page_hosts entries must be strings")
            host = value.strip().lower()
            if (
                not 1 <= len(host) <= 262
                or any(char not in _PAGE_HOST_CHARACTERS for char in host)
                or host.startswith((".", ":"))
            ):
                raise ValueError(
                    f"excluded_page_hosts entry must be host[:port], got {value!r}"
                )
            normalized.add(host)
        return sorted(normalized)

    def page_host_excluded(self, url: str) -> bool:
        """Whether page-link following must not enter ``url`` (another target's page host)."""
        if not self.excluded_page_hosts:
            return False
        from bundleInspector.core.url_utils import page_host_key

        host = page_host_key(url)
        return host is not None and host in self.excluded_page_hosts

    # DQ-O07: fail CLOSED on out-of-range limits instead of silently producing a degenerate crawl.
    @field_validator("max_depth", "max_pages", "max_js_files", "max_redirects",
                     "max_route_exploration", "max_retries", "max_file_size")
    @classmethod
    def _reject_negative_ints(cls, v: int, info: Any) -> int:
        if isinstance(v, int) and v < 0:
            raise ValueError(f"{info.field_name} must be >= 0, got {v}")
        return v

    def admits_page(self, visited: int) -> bool:
        """Whether another page may be visited, given how many already were."""
        return self.max_pages is None or visited < self.max_pages

    def admits_asset(self, admitted: int) -> bool:
        """Whether another JavaScript asset may be admitted."""
        return self.max_js_files is None or admitted < self.max_js_files

    def admits_route(self, explored: int) -> bool:
        """Whether another client route may be explored.

        `admits_route(0)` is false exactly when exploration is disabled, which is what a
        `max_route_exploration` of 0 has always meant.
        """
        return self.max_route_exploration is None or explored < self.max_route_exploration

    def clamp_route_count(self, explored: int) -> int:
        """Clamp a resumed route count to the configured budget, or pass it through if lifted."""
        if self.max_route_exploration is None:
            return max(0, explored)
        return min(max(0, explored), max(0, self.max_route_exploration))

    @field_validator("max_file_size")
    @classmethod
    def _bound_artifact_plaintext_size(cls, v: int) -> int:
        if v > SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX:
            raise ValueError(
                "max_file_size must be <= "
                f"{SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX} bytes (64 MiB)"
            )
        return v

    @field_validator("rate_limit", "request_timeout", "page_timeout", "headless_wait_time", "retry_delay")
    @classmethod
    def _reject_bad_floats(cls, v: float, info: Any) -> float:
        if isinstance(v, (int, float)) and (not math.isfinite(v) or v < 0):
            raise ValueError(f"{info.field_name} must be finite and >= 0, got {v}")
        return v

    @field_validator("max_concurrent")
    @classmethod
    def _require_positive_concurrency(cls, v: int) -> int:
        if isinstance(v, int) and v < 1:
            raise ValueError(f"max_concurrent must be >= 1, got {v}")
        return v


# =============================================================================
# Parser Configuration
# =============================================================================

class ParserConfig(StrictConfigModel):
    """Parser configuration."""
    # Tolerance
    tolerant: bool = True
    local_base_url: str | None = None
    partial_on_error: bool = True

    # Features
    extract_strings: bool = True
    extract_calls: bool = True
    extract_imports: bool = True
    # DQ-P13: default True to match the actual pipeline behavior (build_ir has always built the call
    # graph unconditionally, and detectors/correlator depend on it). This flag is now honored, so a
    # caller can set it False to skip the (more expensive) call-graph construction.
    build_call_graph: bool = True

    # Beautify
    beautify: bool = True
    resolve_sourcemaps: bool = True
    # When a first-party script declares no source map (neither a `sourceMappingURL` comment nor
    # a `SourceMap` / `X-SourceMap` response header), request the conventional `<script>.map`
    # once. Only effective while `resolve_sourcemaps` is on; a miss is never reported as lost
    # coverage. Disable to avoid the extra speculative request per script.
    probe_sourcemaps: bool = True
    beautify_max_bytes: int = 1_000_000
    # Base wall-clock window of one asset's parse or analysis worker. It stops work that hangs; normal
    # analysis needs 75 to 100 s per MiB of minified code on a fast desktop CPU. At 75 % of its window
    # the worker stops starting rules and returns everything that completed (the rules that did not
    # complete are reported as coverage loss); the process is stopped only if it has not returned when
    # the window ends.
    analysis_worker_timeout: float = 150.0
    # Size allowance of that window: every MiB of input adds this many seconds, bounded by
    # min(600, 4 x analysis_worker_timeout). 0 keeps one flat window for every asset.
    analysis_worker_timeout_per_mib: float = 600.0
    # Upper bound of that window for a first-party asset collected without limits
    # (`crawler.first_party_unbounded`): the 4 x base and 600 s terms do not apply to it, so a
    # large first-party bundle gets base + per_mib x MiB seconds up to this ceiling.
    first_party_analysis_timeout_ceiling: float = 1800.0

    @model_serializer(mode="wrap")
    def _serialize_pinned_shape(self, handler: SerializerFunctionWrapHandler) -> Any:
        return _omit_default_valued_fields(self, handler(self), _SPARSE_PARSER_OPTIONS)

    @field_validator("beautify_max_bytes")
    @classmethod
    def _validate_beautify_limit(cls, value: int) -> int:
        if value < 0:
            raise ValueError("beautify_max_bytes must be >= 0")
        return value

    @field_validator("local_base_url")
    @classmethod
    def _validate_local_document_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        from pydantic_core import Url

        url = Url(value)
        if (not value.lower().startswith(("http://", "https://")) or not url.host
                or url.username or url.password or len(str(url)) > 8192):
            raise ValueError("base URL must identify an HTTP(S) document")
        return str(url)

    @field_validator("analysis_worker_timeout")
    @classmethod
    def _validate_worker_timeout(cls, value: float) -> float:
        if not math.isfinite(value) or not 0.1 <= value <= 600:
            raise ValueError("analysis_worker_timeout must be finite and in [0.1, 600]")
        return value

    @field_validator("analysis_worker_timeout_per_mib")
    @classmethod
    def _validate_worker_timeout_per_mib(cls, value: float) -> float:
        if not math.isfinite(value) or not 0 <= value <= 600:
            raise ValueError("analysis_worker_timeout_per_mib must be finite and in [0, 600]")
        return value

    @field_validator("first_party_analysis_timeout_ceiling")
    @classmethod
    def _validate_first_party_timeout_ceiling(cls, value: float) -> float:
        if not math.isfinite(value) or not 30 <= value <= 7200:
            raise ValueError("first_party_analysis_timeout_ceiling must be finite and in [30, 7200]")
        return value


# =============================================================================
# Rule Configuration
# =============================================================================

class Base64RescanConfig(StrictConfigModel):
    """Resource limits for static inspection of base64-encoded text in every analyzed script (F04).

    A first-party asset gets four times the candidate and decoded-byte caps (F04 §10.2).
    """

    enabled: bool = True
    min_length: int = Field(default=16, ge=1)
    max_depth: int = Field(default=2, ge=0, le=3)
    include_embedded_runs: bool = True
    include_svg_data_uri: bool = False
    max_candidates_per_asset: int = Field(default=20_000, ge=0)
    max_decoded_bytes_per_asset: int = Field(default=32 << 20, ge=0)
    max_code_payloads_per_asset: int = Field(default=64, ge=0)
    max_literal_bytes: int = Field(default=8 << 20, ge=1)


class RuleConfig(StrictConfigModel):
    """Rule engine configuration."""
    base64_rescan: Base64RescanConfig = Field(default_factory=Base64RescanConfig)

    @model_serializer(mode="wrap")
    def _serialize_pinned_shape(self, handler: SerializerFunctionWrapHandler):  # type: ignore[no-untyped-def]
        data = handler(self)
        if not self.base64_rescan.model_dump(exclude_defaults=True):
            data.pop("base64_rescan", None)
        return data

    # Enabled categories
    enabled_categories: list[str] = Field(default_factory=lambda: [
        "endpoint", "secret", "config", "domain", "flag", "debug", "sink", "upload"
    ])

    # Custom rules file
    custom_rules_file: Path | None = None

    # Confidence thresholds
    min_confidence: str = "low"  # low, medium, high

    @field_validator("min_confidence")
    @classmethod
    def _validate_min_confidence(cls, v: str) -> str:
        """Fail CLOSED on a typo/misconfig instead of silently disabling confidence filtering
        (mirrors the loud handling of unknown enabled_categories). Case/whitespace are normalized."""
        valid = {"low", "medium", "high"}
        norm = v.strip().lower() if isinstance(v, str) else v
        if norm not in valid:
            raise ValueError(f"min_confidence must be one of {sorted(valid)}, got {v!r}")
        return norm

    # Secret detection
    mask_secrets: bool = False  # Legacy option; masking has been removed.
    secret_visible_chars: int = 4
    entropy_threshold: float = 3.5

    @field_validator("entropy_threshold")
    @classmethod
    def _validate_entropy_threshold(cls, v: float) -> float:
        # DQ-O07: NaN/Inf entropy makes filtering non-deterministic; reject it.
        if not math.isfinite(v) or v < 0:
            raise ValueError(f"entropy_threshold must be finite and >= 0, got {v!r}")
        return v

    @field_validator("secret_visible_chars")
    @classmethod
    def _validate_secret_visible_chars(cls, v: int) -> int:
        if isinstance(v, int) and not (0 <= v <= 1024):
            raise ValueError(f"secret_visible_chars must be in [0, 1024], got {v}")
        return v

    # Endpoint detection
    extract_headers: bool = True
    extract_parameters: bool = True

    # enh1: client-side access-control gating detection
    client_side_gating_enabled: bool = True
    client_side_gating_severity: str = "medium"

    @field_validator("enabled_categories")
    @classmethod
    def _normalize_categories(cls, values: list[str]) -> list[str]:
        normalized = [value.strip().lower() for value in values]
        valid = {"endpoint", "secret", "config", "domain", "flag", "debug", "sink", "upload"}
        unknown = [value for value in normalized if value not in valid]
        if unknown:
            raise ValueError(f"unknown enabled_categories: {unknown}")
        return list(dict.fromkeys(normalized))

    @field_validator("client_side_gating_severity")
    @classmethod
    def _validate_gating_severity(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"info", "low", "medium", "high", "critical"}:
            raise ValueError("client_side_gating_severity is invalid")
        return normalized

    # enh2: dormant / hidden endpoint detection (declared in JS but never called at runtime)
    dormant_endpoint_detection_enabled: bool = True

    # enh7: runtime endpoint surfacing (HTTP/WS the app CALLED at runtime but static analysis
    # never found -- the complement of dormant detection). Scan-only; first-party scoped.
    runtime_endpoint_surfacing_enabled: bool = True


# =============================================================================
# Output Configuration
# =============================================================================


def normalize_output_locale(value: object) -> str:
    """Normalize supported dashboard locale tags to the stored artifact locale."""
    if not isinstance(value, str):
        raise ValueError("output.locale must be a string")
    normalized = value.strip().lower().replace("_", "-")
    if normalized == "auto":
        return normalized
    primary = normalized.split("-", 1)[0]
    if primary in {"en", "ko"}:
        return primary
    raise ValueError("output.locale must resolve to en, ko, or auto")



class OutputConfig(StrictConfigModel):
    """Output configuration."""
    # Format. Default is the self-contained enterprise dashboard (rendered by the ``html`` format).
    format: OutputFormat = OutputFormat.HTML
    locale: Literal["en", "ko", "auto"] = "en"

    @field_validator("locale", mode="before")
    @classmethod
    def _validate_locale(cls, value: object) -> str:
        return normalize_output_locale(value)

    # Files
    output_file: Path | None = None
    output_dir: Path | None = None

    # Content
    include_raw_content: bool = False
    include_ast: bool = False
    include_snippets: bool = True
    snippet_context_lines: int = 3

    @field_validator("snippet_context_lines")
    @classmethod
    def _validate_snippet_context(cls, value: int) -> int:
        if not 0 <= value <= 50:
            raise ValueError("snippet_context_lines must be in [0, 50]")
        return value

    # Filtering
    min_severity: str = "info"
    min_risk_tier: str = "P3"

    # DQ-O07: reject a garbage severity/tier (was an inert string) so misconfig fails closed.
    @field_validator("min_severity")
    @classmethod
    def _validate_min_severity(cls, v: str) -> str:
        valid = {"info", "low", "medium", "high", "critical"}
        norm = v.strip().lower() if isinstance(v, str) else v
        if norm not in valid:
            raise ValueError(f"min_severity must be one of {sorted(valid)}, got {v!r}")
        return norm

    @field_validator("min_risk_tier")
    @classmethod
    def _validate_min_risk_tier(cls, v: str) -> str:
        valid = {"P0", "P1", "P2", "P3"}
        norm = v.strip().upper() if isinstance(v, str) else v
        if norm not in valid:
            raise ValueError(f"min_risk_tier must be one of {sorted(valid)}, got {v!r}")
        return norm


# =============================================================================
# Main Configuration
# =============================================================================

class AdmissionBucketConfig(StrictConfigModel):
    """One measured upper-bound bucket; omitted dimensions are not inferred."""

    input_max_bytes: int = Field(gt=0, le=2**63 - 1, strict=True)
    observed_peak_bytes: int = Field(gt=0, le=(2**63 - 1) // 2, strict=True)
    samples: int = Field(gt=0, le=2**31 - 1, strict=True)
    ast_nodes_max: int | None = Field(default=None, ge=0, le=2**63 - 1, strict=True)
    virtual_sources_max: int | None = Field(default=None, ge=0, le=2**63 - 1, strict=True)


class AdmissionProfileConfig(StrictConfigModel):
    """Explicit external measurements, with a fixed provenance digest and coefficient."""

    evidence_sha256: str = Field(pattern=r"^[0-9a-f]{64}$", strict=True)
    fixed_worker_overhead_bytes: int = Field(ge=0, le=(2**63 - 1) // 2, strict=True)
    buckets: list[AdmissionBucketConfig] = Field(min_length=1, max_length=64)

    @field_validator("buckets")
    @classmethod
    def _validate_bucket_order(cls, value: list[AdmissionBucketConfig]) -> list[AdmissionBucketConfig]:
        sizes = [bucket.input_max_bytes for bucket in value]
        if sizes != sorted(set(sizes)):
            raise ValueError("admission profile buckets must have increasing unique input bounds")
        return value


_JobMemoryMiB: TypeAlias = Annotated[int, Field(ge=1, le=1048576, strict=True)]
_WorkerMemoryMiB: TypeAlias = Annotated[int, Field(ge=1, le=65536, strict=True)]
_InputMultiplier: TypeAlias = Annotated[int, Field(ge=1, le=4096, strict=True)]


class PerformanceConfig(StrictConfigModel):
    """How analysis runs: in this process or in worker processes, how many, and their budget.

    ``execution: auto`` lets the commands choose (`core.execution_policy.automatic_execution`); a
    program that embeds the engine runs it in its own process unless it asks for ``isolated``.
    ``auto`` numbers are read from the machine when a run starts and never stored.
    Work deadlines retain parser.analysis_worker_timeout. Reservations are not
    hard caps. Optional worker-tree limits use OS-specific accounting, not
    whole-application RSS, a performance profile or release-gate approval.
    """

    execution: Literal["auto", "legacy", "isolated"] = "auto"
    workers: int | Literal["auto"] = "auto"
    # These stop a worker that hangs. The first start of a worker reads every module from disk, which
    # takes long on a slow disk or under a virus scanner.
    worker_start_timeout_s: float = Field(default=60.0, gt=0, le=600, allow_inf_nan=False, strict=True)
    result_timeout_s: float = Field(default=60.0, gt=0, le=600, allow_inf_nan=False, strict=True)
    commit_timeout_s: float = Field(default=120.0, gt=0, le=600, allow_inf_nan=False, strict=True)
    cancel_grace_s: float = Field(default=1.0, gt=0, le=30, allow_inf_nan=False, strict=True)
    infrastructure_retries: int = Field(default=1, ge=0, le=1, strict=True)
    checkpoint_interval_s: float | None = Field(
        default=None, gt=0, le=3600, allow_inf_nan=False, strict=True,
    )
    # Persistent parse reuse is opt-in and limited to authorized isolated jobs.
    # Cache limits bound admission to encrypted storage, not process memory.
    parse_cache_enabled: bool = Field(default=False, strict=True)
    ir_cache_enabled: bool = Field(default=False, strict=True)
    static_cache_enabled: bool = Field(default=False, strict=True)
    parse_cache_entry_mib: int = Field(default=16, ge=1, le=64, strict=True)
    parse_cache_quota_mib: int = Field(default=256, ge=1, le=8192, strict=True)
    parse_cache_max_entries: int = Field(default=512, ge=1, le=65536, strict=True)
    # Additive oversized-report packaging is separate from source authority.
    # Retained package bytes include older exact generations and orphan pages.
    report_package_enabled: bool = Field(default=False, strict=True)
    report_package_quota_mib: int = Field(default=8192, ge=1, le=1048576, strict=True)
    # Admission reservations are policy estimates, not an OS RSS cap. They only
    # apply to isolated analysis; collection/report retention remain separate.
    # Under an automatic budget an input estimated above it runs alone; under a
    # configured one it is refused.
    job_memory_mib: _JobMemoryMiB | Literal["auto"] = "auto"
    controller_reserve_mib: int = Field(default=512, ge=1, le=1048576, strict=True)
    worker_reserve_mib: int = Field(default=256, ge=1, le=65536, strict=True)
    # An integer is an exact limit of the operating system for each worker (a Windows job, a Linux
    # cgroup). "auto" watches the worker instead: half of the machine's memory, or more where 4 GiB
    # stay free. A script that reaches a limit is analyzed as text only. None: no limit.
    worker_memory_limit_mib: _WorkerMemoryMiB | Literal["auto"] | None = "auto"
    # An existing, explicitly delegated Linux cgroup-v2 parent. Validation here
    # is lexical and platform-independent; the native backend verifies access.
    worker_cgroup_parent: str | None = Field(default=None, strict=True)
    input_memory_multiplier: _InputMultiplier | Literal["auto"] = "auto"
    admission_profile: AdmissionProfileConfig | None = None
    queue_body_mib: int = Field(default=64, ge=1, le=1024, strict=True)
    ipc_message_kib: int = Field(default=2048, ge=32, le=2048, strict=True)
    serialized_payload_max_mib: int = Field(default=64, ge=1, le=256, strict=True)
    spill_max_mib: int = Field(default=8192, ge=1, le=1048576, strict=True)

    @field_validator("workers", mode="before")
    @classmethod
    def _validate_workers(cls, value: object) -> int | str:
        if (type(value) is str and value == "auto") or (type(value) is int and 1 <= value <= 64):
            return value
        raise ValueError("workers must be an integer in [1, 64] or auto")

    @field_validator("worker_cgroup_parent", mode="before")
    @classmethod
    def _validate_worker_cgroup_parent(cls, value: Any) -> str | None:
        if value is None:
            return None
        if (
            type(value) is not str
            or not value.startswith("/")
            or "\\" in value
            or any(part in {"", ".", ".."} for part in value.split("/")[1:])
            or any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)
        ):
            raise ValueError("worker_cgroup_parent must be a canonical absolute POSIX non-root path")
        return value


# The closed set of the active probe groups, in the order they run. ``storage.models`` imports it
# from here: this module may not import another project module (`validation.release_evidence`).
ServerProbeGroup = Literal[
    "icon", "notfound", "range", "tls", "methods", "rawhttp", "h2", "tls_anomaly", "confirm",
    "graphql", "waf", "dns", "origin",
]
SERVER_PROBE_GROUPS: tuple[str, ...] = get_args(ServerProbeGroup)
# Names the command line accepts for a set of groups; a configuration file lists the groups.
SERVER_PROBE_PRESETS: dict[str, tuple[str, ...]] = {
    "none": (), "basic": SERVER_PROBE_GROUPS[:4], "extended": SERVER_PROBE_GROUPS[:9], "all": SERVER_PROBE_GROUPS,
}


class ServerInfoConfig(StrictConfigModel):
    """Server identification. An empty ``probes`` list sends no request."""

    enabled: bool = Field(default=True, strict=True)
    probes: list[ServerProbeGroup] = Field(default_factory=list)
    max_requests_per_origin: int = Field(default=40, ge=1, le=64, strict=True)
    max_origins: int = Field(default=10, ge=1, le=64, strict=True)
    probe_interval_s: float = Field(default=1.0, ge=0.5, le=60, allow_inf_nan=False)
    probe_timeout_s: float = Field(default=10.0, gt=0, le=60, allow_inf_nan=False)
    probe_deadline_s: float = Field(default=300.0, gt=0, le=3600, allow_inf_nan=False)
    doh_resolver: Literal["cloudflare", "google"] = "cloudflare"
    min_level: Literal["low", "medium", "high"] = "low"

    @field_validator("probes")
    @classmethod
    def _canonical_probes(cls, value: list[str]) -> list[str]:
        return [group for group in SERVER_PROBE_GROUPS if group in value]


class Config(StrictConfigModel):
    """Main configuration for BundleInspector."""
    # Sub-configurations
    scope: ScopeConfig = Field(default_factory=ScopeConfig)
    auth: AuthConfig = Field(default_factory=AuthConfig)
    crawler: CrawlerConfig = Field(default_factory=CrawlerConfig)
    parser: ParserConfig = Field(default_factory=ParserConfig)
    rules: RuleConfig = Field(default_factory=RuleConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    performance: PerformanceConfig = Field(default_factory=PerformanceConfig)
    server_info: ServerInfoConfig = Field(default_factory=ServerInfoConfig)

    @model_serializer(mode="wrap")
    def _serialize_pinned_shape(self, handler: SerializerFunctionWrapHandler) -> Any:
        data = handler(self)
        if not self.server_info.model_dump(exclude_defaults=True):
            data.pop("server_info", None)
        return data

    # Logging
    log_level: LogLevel = LogLevel.INFO
    verbose: bool = False
    quiet: bool = False

    # Storage
    cache_dir: Path = Field(
        default_factory=lambda: Path.home() / ".bundleInspector" / "cache"
    )
    temp_dir: Path | None = None

    # Job
    job_id: str | None = None
    resume: bool = False

    @field_validator("job_id")
    @classmethod
    def _validate_job_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_portable_component(value, label="job_id")

    @classmethod
    def from_file(cls, path: Path) -> Config:
        """Load configuration from YAML/JSON file."""
        import json

        # utf-8-sig tolerates a UTF-8 BOM (common from Windows editors) which plain utf-8
        # would leave in place and crash json.loads / the YAML loader.
        content = path.read_text(encoding="utf-8-sig")

        if path.suffix in (".yaml", ".yml"):
            data = load_yaml(content)
        else:
            data = json.loads(content)

        crawler = data.get("crawler") if isinstance(data, dict) else None
        if isinstance(crawler, dict):
            internal = sorted(_INTERNAL_CRAWLER_OPTIONS.intersection(crawler))
            if internal:
                raise ValueError(
                    "crawler options set by the scan itself cannot be configured: "
                    + ", ".join(f"crawler.{name}" for name in internal)
                )
        return cls.model_validate(data)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for storage."""
        return self.model_dump(mode="json")

    def to_report_dict(self) -> dict[str, Any]:
        """Serialize the original analysis settings, including authentication values."""
        return self.to_dict()

    def ensure_dirs(self) -> None:
        """Ensure required directories exist."""
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
        except PermissionError:
            fallback = Path.cwd() / ".bundleInspector" / "cache"
            fallback.mkdir(parents=True, exist_ok=True)
            self.cache_dir = fallback
        if self.temp_dir:
            self.temp_dir.mkdir(parents=True, exist_ok=True)
        if self.output.output_dir:
            self.output.output_dir.mkdir(parents=True, exist_ok=True)


# =============================================================================
# Configuration helpers
# =============================================================================

def redact_config_secrets(config_dict: dict[str, Any]) -> dict[str, Any]:
    """Return an independent configuration copy without hiding authentication values."""
    import copy
    return copy.deepcopy(config_dict)


def get_default_config() -> Config:
    """Get default configuration."""
    return Config()


def create_config(
    seed_urls: list[str],
    scope_domains: list[str] | None = None,
    auth_cookies: dict[str, str] | None = None,
    auth_headers: dict[str, str] | None = None,
    depth: int = 3,
    rate_limit: float = 1.0,
    headless: bool = True,
    output_format: str = "html",
    output_file: str | None = None,
    verbose: bool = False,
    bearer_token: str | None = None,
    basic_auth: tuple[str, str] | None = None,
    user_agent: str | None = None,
) -> Config:
    """Create configuration from common parameters."""
    crawler_kwargs: dict[str, Any] = {
        "max_depth": depth,
        "rate_limit": rate_limit,
        "use_headless": headless,
    }
    if user_agent:
        crawler_kwargs["user_agent"] = user_agent

    config = Config(
        auth=AuthConfig(
            cookies=auth_cookies or {},
            headers=auth_headers or {},
            bearer_token=bearer_token,
            basic_auth=basic_auth,
        ),
        crawler=CrawlerConfig(**crawler_kwargs),
        output=OutputConfig(
            format=OutputFormat(output_format),
            output_file=Path(output_file) if output_file else None,
        ),
        verbose=verbose,
    )

    # Add scope from seed URLs
    for url in seed_urls:
        config.scope.add_seed_domain(url)

    # Add explicit scope domains
    if scope_domains:
        config.scope.allowed_domains.extend(scope_domains)

    return config
