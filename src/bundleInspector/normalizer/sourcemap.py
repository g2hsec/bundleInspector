"""
Source map resolver.

Fetches and parses source maps to recover original source.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import posixpath
import re
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from types import TracebackType
from typing import TYPE_CHECKING, Any, Literal
from urllib.parse import unquote_to_bytes, urljoin, urlsplit, urlunsplit

from bundleInspector.core.rate_limiter import AdaptiveRateLimiter, RateLimiter, http_retry_delay
from bundleInspector.core.text_decode import loads_json_text, usv_text
from bundleInspector.parser.lexical_context import code_context_offsets, line_comment_end

if TYPE_CHECKING:
    from bundleInspector.core.collection_limits import CollectionLimitPolicy
    from bundleInspector.core.server_info.observer import ServerInfoObserver

# NOTE: httpx is imported lazily inside the two async methods that need it (setup /
# _fetch_sourcemap). This keeps `import bundleInspector.normalizer.sourcemap` httpx-free so
# the light per-asset analysis module (which imports SourceMapResolver for offline position
# mapping only) does not drag httpx into spawned worker processes.


_DIRECTIVE_START = re.compile(r"(//|/\*)\s*[#@]\s*(sourceMappingURL|sourceURL)\s*=", re.IGNORECASE)
# `SourceMap` is the standard response header; `X-SourceMap` is its deprecated spelling.
_SOURCEMAP_HEADER_NAMES = ("sourcemap", "x-sourcemap")
_MAX_SOURCEMAP_REFERENCE_CHARS = 4096
_REFERENCE_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]{0,31}):")
# Only hand-written source contains JSX. Its parser needs about 25 bytes of memory per byte of text.
_MAX_JSX_SOURCE = 8 * 1024 * 1024
_PROBE_SCRIPT_SUFFIXES = (".js", ".mjs", ".cjs")


def iter_source_directives(source: str) -> Iterator[tuple[int, str, str]]:
    """Yield the offset, name and target of each directive attached to a real JS comment."""
    candidates = list(_DIRECTIVE_START.finditer(source))
    if not candidates:
        return
    offsets = {match.start() for match in candidates}
    starts = None
    if "</" in source and len(source) <= _MAX_JSX_SOURCE:
        from bundleInspector.parser.tree_sitter_backend import jsx_comment_starts

        starts = jsx_comment_starts(source, offsets)
    if starts is None:
        starts = code_context_offsets(source, offsets)
    for match in candidates:
        if match.start() not in starts:
            continue
        if match[1] == "//":
            end = line_comment_end(source, match.start() + 2)
        else:
            end = source.find("*/", match.start() + 2)
            if end < 0:
                end = len(source)
        target = source[match.end():end].strip()
        if target and not any(ch.isspace() for ch in target):
            yield match.start(), match[2], target


def sourcemap_header_reference(headers: Mapping[str, str] | None) -> str | None:
    """Return the map reference of a ``SourceMap`` / ``X-SourceMap`` response header.

    The header is the standard way to link a map without touching the script body. Only a
    bounded, whitespace-free relative or http(s) reference is accepted; anything else
    (``data:``, other schemes, control characters) is ignored rather than reported, because
    a malformed header says nothing about whether a map exists.
    """
    if not headers:
        return None
    for wanted in _SOURCEMAP_HEADER_NAMES:
        for name, value in headers.items():
            if not isinstance(name, str) or name.lower() != wanted or not isinstance(value, str):
                continue
            reference = value.strip()
            if (
                not reference
                or len(reference) > _MAX_SOURCEMAP_REFERENCE_CHARS
                or any(char.isspace() or ord(char) < 0x20 or ord(char) == 0x7F for char in reference)
            ):
                continue
            scheme = _REFERENCE_SCHEME.match(reference)
            if scheme is not None and scheme.group(1).lower() not in {"http", "https"}:
                continue
            return reference
    return None


def sourcemap_probe_url(js_url: str) -> str | None:
    """Conventional sibling map location of a script: ``<script path>.map``.

    Bundlers write the map next to the file they describe, keeping the query string a
    signed or versioned URL needs. Only a script URL (``.js`` / ``.mjs`` / ``.cjs``) has
    such a sibling.
    """
    try:
        parts = urlsplit(js_url)
    except ValueError:
        return None
    if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
        return None
    if not parts.path.lower().endswith(_PROBE_SCRIPT_SUFFIXES):
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path + ".map", parts.query, ""))


@dataclass
class SourceMapSection:
    """One zero-based generated offset and its nested source map."""

    offset_line: int
    offset_column: int
    sourcemap: SourceMapInfo


@dataclass
class SourceMapInfo:
    """Information about a source map."""
    url: str | None
    content: str | None
    is_inline: bool
    sources: list[str]
    sources_content: list[str | None]
    mappings: str
    source_root: str | None = None
    sections: list[SourceMapSection] = field(default_factory=list)
    diagnostics: list[str] = field(default_factory=list)
    supplemental_sources: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "content": self.content,
            "is_inline": self.is_inline,
            "sources": list(self.sources),
            "sources_content": list(self.sources_content),
            "mappings": self.mappings,
            "source_root": self.source_root,
            "diagnostics": list(self.diagnostics),
            "supplemental_sources": dict(self.supplemental_sources),
            "sections": [
                {
                    "offset_line": section.offset_line,
                    "offset_column": section.offset_column,
                    "sourcemap": section.sourcemap.to_dict(),
                }
                for section in self.sections
            ],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any], *, _depth: int = 0) -> SourceMapInfo:
        if _depth > 4:
            raise ValueError("source map section depth exceeds checkpoint limit")
        sections = []
        raw_sections = data.get("sections")
        if isinstance(raw_sections, list):
            if len(raw_sections) > 10_000:
                raise ValueError("source map section count exceeds checkpoint limit")
            for raw_section in raw_sections:
                if not isinstance(raw_section, dict):
                    continue
                nested = raw_section.get("sourcemap")
                line = raw_section.get("offset_line")
                column = raw_section.get("offset_column")
                if (
                    isinstance(nested, dict)
                    and isinstance(line, int)
                    and isinstance(column, int)
                    and line >= 0
                    and column >= 0
                ):
                    sections.append(
                        SourceMapSection(
                            line,
                            column,
                            cls.from_dict(nested, _depth=_depth + 1),
                        )
                    )
        raw_sources = data.get("sources")
        raw_sources_content = data.get("sources_content")
        raw_mappings = data.get("mappings")
        raw_source_root = data.get("source_root")
        return cls(
            url=data.get("url") if isinstance(data.get("url"), str) else None,
            content=data.get("content") if isinstance(data.get("content"), str) else None,
            is_inline=bool(data.get("is_inline")),
            sources=[item for item in raw_sources if isinstance(item, str)]
            if isinstance(raw_sources, list)
            else [],
            sources_content=[
                item if isinstance(item, str) else None for item in raw_sources_content
            ]
            if isinstance(raw_sources_content, list)
            else [],
            mappings=raw_mappings if isinstance(raw_mappings, str) else "",
            source_root=raw_source_root if isinstance(raw_source_root, str) else None,
            sections=sections,
            diagnostics=[
                item for item in data.get("diagnostics", []) if isinstance(item, str)
            ] if isinstance(data.get("diagnostics"), list) else [],
            supplemental_sources={
                str(key): str(value)
                for key, value in data.get("supplemental_sources", {}).items()
                if isinstance(key, str) and isinstance(value, str)
            } if isinstance(data.get("supplemental_sources"), dict) else {},
        )


@dataclass(frozen=True)
class SourceMapDiagnostic:
    """Bounded, secret-free outcome of the most recent resolution attempt."""

    status: Literal["not_found", "resolved", "failed"]
    discovered: bool
    reason: str | None = None
    reference: str | None = None
    http_status: int | None = None


@dataclass
class OriginalPosition:
    """Original source position."""
    source: str
    line: int
    column: int
    name: str | None


class SourceMapResolver:
    """
    Resolve and parse JavaScript source maps.
    """

    SOURCEMAP_PRAGMA_PATTERN = re.compile(
        r"^\s*[#@]\s*sourceMappingURL\s*=\s*(\S+)\s*$",
        re.IGNORECASE,
    )

    # Inline maps may be base64 or RFC 2397 percent-encoded JSON.
    DATA_SOURCEMAP_PATTERN = re.compile(
        r"data:application/json(?:;charset=[^;,]+)?(?P<base64>;base64)?,(?P<payload>.*)$",
        re.IGNORECASE,
    )

    MAX_REDIRECTS = 5
    MAX_SOURCEMAP_BYTES = 10 * 1024 * 1024
    MAX_SECTIONS = 10_000
    MAX_SECTION_DEPTH = 4
    MAX_VLQ_VALUE_CHARS = 12

    def __init__(
        self,
        timeout: float = 30.0,
        rate_limiter: RateLimiter | None = None,
        headers_for_url: Callable[[str], Mapping[str, str]] | None = None,
        is_allowed: Callable[[str], bool] | None = None,
        max_retries: int = 0,
        retry_delay: float = 0.0,
        *,
        follow_redirects: bool = True,
        max_redirects: int | None = None,
        limits: CollectionLimitPolicy | None = None,
        max_sourcemap_bytes: int | None = None,
    ):
        """``follow_redirects`` / ``max_redirects`` carry the crawler's redirect policy
        (``crawler.follow_redirects`` / ``crawler.max_redirects``) to every map request; the
        resolver never counts more than :attr:`MAX_REDIRECTS` hops whatever the policy allows.

        ``limits`` (F-05) lifts the redirect count, the body size and the request spacing for a
        first-party, in-scope map URL (and the size for an inline map of such a script): a hop
        between two unbounded URLs is not counted, and such a map may reach
        ``collection_limits.FIRST_PARTY_SOURCEMAP_BYTES``. ``max_sourcemap_bytes`` replaces
        :attr:`MAX_SOURCEMAP_BYTES` for this resolver (a worker request carries the limit its
        controller decided).
        """
        self.timeout = timeout
        self.rate_limiter = rate_limiter
        self.headers_for_url = headers_for_url
        self.is_allowed = is_allowed
        self.max_retries = max(0, int(max_retries))
        self.retry_delay = max(0.0, float(retry_delay))
        self.follow_redirects = bool(follow_redirects)
        self.max_redirects = self._redirect_bound(max_redirects)
        self.limits = limits
        self.max_sourcemap_bytes = (
            None if max_sourcemap_bytes is None else max(0, int(max_sourcemap_bytes))
        )
        self._client: Any | None = None
        self._response_observer: ServerInfoObserver | None = None
        self.last_diagnostic = SourceMapDiagnostic(
            status="not_found",
            discovered=False,
        )

    @classmethod
    def _redirect_bound(cls, max_redirects: int | None) -> int:
        """Redirect hops a map request may follow: the policy's limit, never above our own."""
        if max_redirects is None:
            return cls.MAX_REDIRECTS
        return min(cls.MAX_REDIRECTS, max(0, int(max_redirects)))

    def map_byte_limit(self, url: str | None) -> int:
        """The body limit of a map at ``url`` - or inline in the script at ``url``."""
        bounded = (
            self.MAX_SOURCEMAP_BYTES
            if self.max_sourcemap_bytes is None
            else self.max_sourcemap_bytes
        )
        if self.limits is None:
            return bounded
        return self.limits.max_sourcemap_bytes(url, bounded)

    @staticmethod
    def _diagnostic_reference(reference: str, *, inline: bool = False) -> str:
        if inline:
            return "[inline-source-map]"
        digest = hashlib.sha256(reference.encode("utf-8", "replace")).hexdigest()[:16]
        try:
            parsed = urlsplit(reference)
            if parsed.scheme in {"http", "https"} and parsed.hostname:
                host = parsed.hostname.lower()
                port = f":{parsed.port}" if parsed.port else ""
                return f"{parsed.scheme.lower()}://{host}{port}/[path-{digest}]"
        except ValueError:
            pass
        return f"[source-map-reference-{digest}]"

    def _record_failure(
        self,
        reason: str,
        reference: str,
        *,
        inline: bool = False,
        http_status: int | None = None,
    ) -> None:
        self.last_diagnostic = SourceMapDiagnostic(
            status="failed",
            discovered=True,
            reason=reason,
            reference=self._diagnostic_reference(reference, inline=inline),
            http_status=http_status,
        )

    def bind_response_observer(self, observer: ServerInfoObserver) -> None:
        """Report every response of this resolver to the scan's server information."""
        self._response_observer = observer

    async def setup(self) -> None:
        """Initialize HTTP client."""
        import httpx

        from bundleInspector.core.safe_http import build_pinned_transport
        from bundleInspector.core.server_info.observer import response_hooks

        self._client = httpx.AsyncClient(
            timeout=self.timeout,
            transport=build_pinned_transport(max_connections=1),
            # Redirect targets are attacker-controlled and must be validated one hop at a time.
            follow_redirects=False,
            trust_env=False,
            **response_hooks(self._response_observer, "sourcemap"),
        )

    async def teardown(self) -> None:
        """Close HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> SourceMapResolver:
        await self.setup()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.teardown()

    def find_sourcemap_url(self, js_content: str) -> str | None:
        """
        Find sourceMappingURL in JS content.

        Args:
            js_content: JavaScript source code

        Returns:
            Source map URL or None
        """
        found: str | None = None
        for _, name, target in iter_source_directives(js_content):
            if name.lower() == "sourcemappingurl":
                found = target
        return found

    async def resolve(
        self,
        js_content: str,
        js_url: str,
    ) -> SourceMapInfo | None:
        """
        Resolve source map for JS content.

        Args:
            js_content: JavaScript source code
            js_url: URL of the JavaScript file

        Returns:
            SourceMapInfo or None if not available
        """
        sourcemap_ref = self.find_sourcemap_url(js_content)
        if not sourcemap_ref:
            self.last_diagnostic = SourceMapDiagnostic(
                status="not_found",
                discovered=False,
            )
            return None
        return await self.resolve_reference(sourcemap_ref, js_url)

    @staticmethod
    def _without_xssi_guard(content: str) -> str:
        """Drop a byte-order mark and the ``)]}'`` guard line a map may be served with.

        The source map specification lets a server prepend a line starting with ``)]}`` to
        defeat cross-site script inclusion and requires consumers to skip that line.
        """
        text = content.lstrip("\ufeff")
        if text.lstrip(" \t\r\n").startswith(")]}"):
            _, _, text = text.partition("\n")
        return text

    @classmethod
    def _looks_like_sourcemap(cls, content: str) -> bool:
        """Cheap shape check that separates a real map from a catch-all 200 page."""
        head = cls._without_xssi_guard(content[:512]).lstrip(" \t\r\n")
        return head.startswith("{") and ('"mappings"' in content or '"sections"' in content)

    async def probe_sourcemap_content(
        self,
        js_url: str,
        *,
        follow_redirects: bool | None = None,
        max_redirects: int | None = None,
    ) -> tuple[str, str] | None:
        """Request the conventional ``<script>.map`` once; a miss is "no map", never a failure.

        Nothing announced this map, so every unsuccessful outcome - an HTTP error, a scope or
        network-policy rejection, an oversized or non-map body - leaves the diagnostic at
        ``not_found``. The request itself runs under the same scope, request-URL, redirect, size
        and rate-limit policy as a declared map, with a single attempt. ``follow_redirects`` /
        ``max_redirects`` can only tighten the resolver's redirect policy for this request.
        """
        target = sourcemap_probe_url(js_url)
        acquired = (
            await self._fetch_sourcemap_content(
                target,
                max_attempts=1,
                follow_redirects=follow_redirects,
                max_redirects=max_redirects,
            )
            if target is not None
            else None
        )
        if acquired is not None and self._looks_like_sourcemap(acquired[0]):
            return acquired
        self.last_diagnostic = SourceMapDiagnostic(status="not_found", discovered=False)
        return None

    async def probe(self, js_url: str) -> SourceMapInfo | None:
        """Resolve the conventional sibling map of a script that declares none."""
        acquired = await self.probe_sourcemap_content(js_url)
        if acquired is None:
            return None
        content, final_url = acquired
        result = self._parse_sourcemap_json(
            content, is_inline=False, url=final_url, max_bytes=self.map_byte_limit(final_url),
        )
        if result is None:
            self.last_diagnostic = SourceMapDiagnostic(status="not_found", discovered=False)
            return None
        self.last_diagnostic = SourceMapDiagnostic(
            status="resolved",
            discovered=True,
            reference=self._diagnostic_reference(final_url),
        )
        return result

    async def resolve_reference(
        self,
        sourcemap_ref: str,
        js_url: str,
    ) -> SourceMapInfo | None:
        """Resolve an already-discovered map reference (a directive or a response header)."""
        # Check for inline source map
        inline_match = self.DATA_SOURCEMAP_PATTERN.match(sourcemap_ref)
        if inline_match:
            result = self._parse_inline_sourcemap(
                inline_match.group("payload"),
                base64_encoded=bool(inline_match.group("base64")),
                max_bytes=self.map_byte_limit(js_url),
            )
            if result is None:
                self._record_failure(
                    "inline_decode_or_parse_error",
                    sourcemap_ref,
                    inline=True,
                )
            else:
                self.last_diagnostic = SourceMapDiagnostic(
                    status="resolved",
                    discovered=True,
                    reference=self._diagnostic_reference(sourcemap_ref, inline=True),
                )
            return result

        # External source map
        try:
            sourcemap_url = urljoin(js_url, sourcemap_ref)
        except (TypeError, ValueError):
            self._record_failure("invalid_sourcemap_url", sourcemap_ref)
            return None
        return await self._fetch_sourcemap(sourcemap_url)

    def parse_content(
        self,
        content: str,
        *,
        url: str | None = None,
        is_inline: bool = False,
        asset_url: str | None = None,
    ) -> SourceMapInfo | None:
        """Parse already-available map content without performing network I/O.

        The size limit is the map URL's, or for an inline map that of its script (``asset_url``).
        """
        reference = url or "embedded-source-map"
        limit = self.map_byte_limit(asset_url if is_inline or url is None else url)
        if (len(content) > limit
                or len(content.encode("utf-8", "surrogatepass")) > limit):
            self._record_failure("response_too_large", reference, inline=is_inline)
            return None
        result = self._parse_sourcemap_json(content, is_inline=is_inline, url=url, max_bytes=limit)
        if result is None:
            self._record_failure(
                "malformed_sourcemap",
                reference,
                inline=is_inline,
            )
            return None
        self.last_diagnostic = SourceMapDiagnostic(
            status="resolved",
            discovered=True,
            reference=self._diagnostic_reference(reference, inline=is_inline),
        )
        return result

    def _parse_inline_sourcemap(
        self,
        encoded_content: str,
        *,
        base64_encoded: bool,
        max_bytes: int | None = None,
    ) -> SourceMapInfo | None:
        """Parse a bounded base64 or percent-encoded RFC 2397 source map.

        ``max_bytes`` is the decoded limit (by default the resolver's bounded limit).
        """
        limit = self.map_byte_limit(None) if max_bytes is None else max_bytes
        encoded_limit = (
            (limit * 4 // 3) + 4
            if base64_encoded
            else limit * 3
        )
        if len(encoded_content) > encoded_limit:
            return None
        try:
            raw = (
                base64.b64decode(encoded_content, validate=True)
                if base64_encoded
                else unquote_to_bytes(encoded_content)
            )
            if len(raw) > limit:
                return None
            decoded = raw.decode("utf-8")
            return self._parse_sourcemap_json(decoded, is_inline=True, max_bytes=limit)
        except (ValueError, UnicodeError):
            return None

    async def _bounded_get(
        self,
        url: str,
        headers: Mapping[str, str],
        max_bytes: int | None = None,
    ) -> tuple[int, dict[str, str], str | None, bool]:
        """Return status/headers/bounded UTF-8 body without buffering oversized responses."""
        client = self._client
        if client is None:
            raise RuntimeError("source map HTTP client is unavailable")
        limit = self.map_byte_limit(url) if max_bytes is None else max_bytes
        stream = getattr(client, "stream", None)
        if callable(stream):
            kwargs = {"headers": dict(headers)} if headers else {}
            async with stream("GET", url, **kwargs) as response:
                status = int(response.status_code)
                response_headers = {
                    str(key).lower(): str(value) for key, value in response.headers.items()
                }
                if status != 200:
                    return status, response_headers, None, False
                content_length = response_headers.get("content-length")
                try:
                    if content_length is not None and int(content_length) > limit:
                        return status, response_headers, None, True
                except ValueError:
                    pass
                body = bytearray()
                chunks = response.aiter_bytes()
                try:
                    async for chunk in chunks:
                        if len(body) + len(chunk) > limit:
                            return status, response_headers, None, True
                        body.extend(chunk)
                finally:
                    close_chunks = getattr(chunks, "aclose", None)
                    if callable(close_chunks):
                        await close_chunks()
                try:
                    return status, response_headers, bytes(body).decode("utf-8"), False
                except UnicodeDecodeError:
                    return status, response_headers, None, False

        response = (
            await client.get(url, headers=dict(headers))
            if headers
            else await client.get(url)
        )
        status = int(response.status_code)
        response_headers = {
            str(key).lower(): str(value)
            for key, value in (getattr(response, "headers", {}) or {}).items()
        }
        if status != 200:
            return status, response_headers, None, False
        content = str(getattr(response, "text", "") or "")
        too_large = len(content.encode("utf-8", errors="replace")) > limit
        return status, response_headers, None if too_large else content, too_large

    async def _fetch_sourcemap(self, url: str) -> SourceMapInfo | None:
        """Fetch and parse external source map."""
        acquired = await self._fetch_sourcemap_content(url)
        if acquired is None:
            return None
        content, final_url = acquired
        try:
            result = self._parse_sourcemap_json(
                content, is_inline=False, url=final_url,
                max_bytes=self.map_byte_limit(final_url),
            )
            if result is None:
                self._record_failure("malformed_sourcemap", final_url)
            else:
                self.last_diagnostic = SourceMapDiagnostic(
                    status="resolved", discovered=True,
                    reference=self._diagnostic_reference(final_url),
                )
            return result
        except Exception:
            self._record_failure("fetch_error", final_url)
            return None

    async def _fetch_sourcemap_content(
        self,
        url: str,
        *,
        max_attempts: int | None = None,
        follow_redirects: bool | None = None,
        max_redirects: int | None = None,
    ) -> tuple[str, str] | None:
        """Acquire bounded text under the existing network policy, without parsing.

        ``max_attempts`` overrides the configured retry budget (a speculative probe is
        sent once). ``follow_redirects`` / ``max_redirects`` tighten, never loosen, the
        resolver's redirect policy for this request; every hop is scope- and request-URL-checked.
        With ``limits`` a hop between two first-party, in-scope URLs is not counted toward that
        limit (the loop check and the 20-hop ceiling still apply), and such a URL is requested
        without waiting for the request spacing.
        """
        from bundleInspector.core.safe_http import REDIRECT_CEILING, RedirectChain
        from bundleInspector.core.security import is_url_safe

        diagnostic_url = url
        if not self._client:
            await self.setup()
        if not self._client:
            self._record_failure("client_unavailable", diagnostic_url)
            return None

        follows = self.follow_redirects and follow_redirects is not False
        redirect_limit = (
            self.max_redirects
            if max_redirects is None
            else min(self.max_redirects, self._redirect_bound(max_redirects))
        )
        current_url = url
        limits = self.limits
        chain = (
            RedirectChain(redirect_limit)
            if limits is None
            else limits.redirect_chain(redirect_limit)
        )
        redirect_statuses = {301, 302, 303, 307, 308}
        try:
            # The last visit only records the refusal if the previous response redirected; the
            # chain refuses a visit beyond its limit or the 20-hop ceiling before this ends.
            for hop in range(REDIRECT_CEILING + 2):
                # Validate immediately before every network egress (scope, then an http/https URL
                # with a host). With automatic redirects disabled, no redirect can bypass this check
                # or carry implicit auth / custom headers to another origin (this resolver
                # deliberately sends none).
                if self.is_allowed is not None and not self.is_allowed(current_url):
                    self._record_failure(
                        "out_of_scope_redirect" if hop else "out_of_scope_url",
                        current_url,
                    )
                    return None
                is_safe, _reason = is_url_safe(current_url)
                if not is_safe:
                    self._record_failure(
                        "unsafe_redirect" if hop else "unsafe_url",
                        current_url,
                    )
                    return None

                if reason := chain.admit(current_url):
                    self._record_failure(reason, current_url)
                    return None
                attempts = (
                    self.max_retries + 1 if max_attempts is None else max(1, max_attempts)
                )
                for attempt in range(attempts):
                    if self.rate_limiter is not None:
                        if limits is None or limits.paced(current_url):
                            await self.rate_limiter.acquire(current_url)
                        else:
                            limits.record_bypass("unpaced", current_url, 1)
                        await self.rate_limiter.acquire_slot()
                    try:
                        request_headers = (
                            dict(self.headers_for_url(current_url))
                            if self.headers_for_url is not None
                            else {}
                        )
                        status_code, response_headers, content, too_large = await self._bounded_get(
                            current_url,
                            request_headers,
                        )
                        if isinstance(self.rate_limiter, AdaptiveRateLimiter):
                            if status_code == 429 or status_code >= 500:
                                await self.rate_limiter.record_error(current_url, status_code)
                            else:
                                await self.rate_limiter.record_success(current_url)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        if isinstance(self.rate_limiter, AdaptiveRateLimiter):
                            await self.rate_limiter.record_error(current_url, 0)
                        if attempt + 1 >= attempts:
                            raise
                        await asyncio.sleep(self.retry_delay)
                        continue
                    finally:
                        if self.rate_limiter is not None:
                            self.rate_limiter.release_slot()
                    if (status_code == 429 or status_code >= 500) and attempt + 1 < attempts:
                        if (
                            limits is not None
                            and status_code in {429, 503}
                            and limits.unbounded(current_url)
                        ):
                            limits.record_bypass("throttle_retry", current_url, 1)
                        await asyncio.sleep(http_retry_delay(
                            status_code, response_headers.get("retry-after"), attempt, self.retry_delay,
                        ))
                        continue
                    break
                if status_code in redirect_statuses:
                    if not follows:
                        self._record_failure("redirect_not_followed", current_url)
                        return None
                    location = response_headers.get("location")
                    if not isinstance(location, str) or not location.strip():
                        self._record_failure("redirect_missing_location", current_url)
                        return None
                    try:
                        current_url = urljoin(current_url, location.strip())
                    except (TypeError, ValueError):
                        self._record_failure("invalid_redirect_url", current_url)
                        return None
                    continue

                if status_code != 200:
                    self._record_failure(
                        "server_throttled" if status_code in {429, 503} else "http_status",
                        current_url,
                        http_status=status_code,
                    )
                    return None
                if too_large:
                    self._record_failure("response_too_large", current_url)
                    return None
                if content is None:
                    self._record_failure("malformed_sourcemap", current_url)
                    return None
                self.last_diagnostic = SourceMapDiagnostic(
                    status="resolved",
                    discovered=True,
                    reference=self._diagnostic_reference(current_url),
                )
                return content, current_url
            return None

        except Exception:
            # ANY failure fetching/decoding an external sourcemap must return None, never
            # abort the scan (a non-200 body, a decode error, a malformed map, etc.).
            self._record_failure("fetch_error", current_url)
            return None

    def _parse_sourcemap_json(
        self,
        content: str,
        is_inline: bool,
        url: str | None = None,
        max_bytes: int | None = None,
    ) -> SourceMapInfo | None:
        """Parse source map JSON.

        Robust against JSON that is valid but not an object (`null`/`[]`/number/string),
        deeply-nested JSON (RecursionError from json.loads), and `null` sources/sourcesContent
        -- each of which would otherwise raise and abort the entire scan.
        """
        if len(content) > (self.map_byte_limit(url) if max_bytes is None else max_bytes):
            return None
        try:
            # `loads_json_text`: one number with more digits than Python converts (in any field)
            # no longer rejects the whole map; it reads as JSON.parse reads it.
            data = loads_json_text(content)
        except (json.JSONDecodeError, ValueError, RecursionError):
            # Maps published in the wild deviate from strict JSON in two harmless ways: the
            # XSSI guard line (or a byte-order mark) in front of the object, and raw control
            # characters - usually line breaks - inside `sourcesContent` strings written by
            # hand-rolled tooling. Neither changes what the map says, so both are accepted
            # rather than losing the original sources.
            try:
                data = loads_json_text(self._without_xssi_guard(content), strict=False)
            except (json.JSONDecodeError, ValueError, RecursionError):
                return None
        if not isinstance(data, dict):
            return None
        return self._parse_sourcemap_object(
            data,
            content=content,
            is_inline=is_inline,
            url=url,
            depth=0,
        )

    def _parse_sourcemap_object(
        self,
        data: dict[str, Any],
        *,
        content: str | None,
        is_inline: bool,
        url: str | None,
        depth: int,
    ) -> SourceMapInfo | None:
        if data.get("version") != 3 or depth > self.MAX_SECTION_DEPTH:
            return None
        source_root = data.get("sourceRoot")
        if source_root is not None and not isinstance(source_root, str):
            return None
        if source_root is not None:
            source_root = usv_text(source_root)
        raw_sections = data.get("sections")
        if raw_sections is not None:
            if (
                not isinstance(raw_sections, list)
                or not raw_sections
                or len(raw_sections) > self.MAX_SECTIONS
                or depth >= self.MAX_SECTION_DEPTH
            ):
                return None
            sections: list[SourceMapSection] = []
            previous_offset: tuple[int, int] | None = None
            for raw_section in raw_sections:
                if not isinstance(raw_section, dict):
                    return None
                raw_offset = raw_section.get("offset")
                nested = raw_section.get("map")
                if not isinstance(raw_offset, dict) or not isinstance(nested, dict):
                    return None
                line = raw_offset.get("line")
                column = raw_offset.get("column")
                if (
                    type(line) is not int
                    or type(column) is not int
                    or line < 0
                    or column < 0
                ):
                    return None
                offset = (line, column)
                if previous_offset is not None and offset <= previous_offset:
                    return None
                nested_map = self._parse_sourcemap_object(
                    nested,
                    content=None,
                    is_inline=is_inline,
                    url=url,
                    depth=depth + 1,
                )
                if nested_map is None:
                    return None
                if source_root and not nested_map.source_root:
                    nested_map.source_root = source_root
                sections.append(SourceMapSection(line, column, nested_map))
                previous_offset = offset
            return SourceMapInfo(
                url=url,
                content=content,
                is_inline=is_inline,
                sources=[],
                sources_content=[],
                mappings="",
                source_root=source_root,
                sections=sections,
                diagnostics=sorted({
                    diagnostic
                    for section in sections
                    for diagnostic in section.sourcemap.diagnostics
                }),
            )

        # JSON `\uD800` escapes can decode to surrogate code points that no source file (bytes
        # decoded as UTF-8) holds and no UTF-8 output can carry; names and original sources are
        # kept as Unicode scalar values (`usv_text`: offsets and line structure unchanged).
        sources = data.get("sources")
        if sources is None:
            normalized_sources: list[str] = []
        elif isinstance(sources, list) and all(isinstance(item, str) for item in sources):
            normalized_sources = [usv_text(item) for item in sources]
        else:
            return None
        sources_content = data.get("sourcesContent")
        if sources_content is None:
            normalized_content: list[str | None] = []
        elif isinstance(sources_content, list) and all(
            item is None or isinstance(item, str) for item in sources_content
        ):
            normalized_content = [
                usv_text(item) if item is not None else None for item in sources_content
            ]
        else:
            return None
        mappings = data.get("mappings", "")
        if not isinstance(mappings, str):
            return None
        result = SourceMapInfo(
            url=url,
            content=content,
            is_inline=is_inline,
            sources=normalized_sources,
            sources_content=normalized_content,
            mappings=mappings,
            source_root=source_root,
        )
        result.diagnostics.extend(self._mapping_diagnostics(mappings))
        return result

    def _mapping_diagnostics(self, mappings: str) -> list[str]:
        value_chars = 0
        for char in mappings:
            if char in ",;":
                if value_chars:
                    return ["vlq_unterminated_value"]
                value_chars = 0
                continue
            digit = self._VLQ_CHAR_MAP.get(char)
            if digit is None:
                return ["vlq_invalid_character"]
            value_chars += 1
            if value_chars > self.MAX_VLQ_VALUE_CHARS:
                return ["vlq_value_too_long"]
            if not digit & 32:
                value_chars = 0
        return ["vlq_unterminated_value"] if value_chars else []

    @staticmethod
    def _escaped_source_name(source_root: str, source: str) -> str:
        root_digest = hashlib.sha256(
            source_root.encode("utf-8", "replace")
        ).hexdigest()[:16]
        source_digest = hashlib.sha256(source.encode("utf-8", "replace")).hexdigest()[:16]
        return f"[source-root:{root_digest}]/[escaped-source:{source_digest}]"

    def _resolve_source_name(self, sourcemap: SourceMapInfo, source: str) -> str:
        source_root = sourcemap.source_root
        if not source_root:
            if not sourcemap.url:
                return source
            try:
                return urljoin(sourcemap.url, source)
            except (TypeError, ValueError):
                return self._escaped_source_name(sourcemap.url, source)

        try:
            resolved_root = (
                urljoin(
                    sourcemap.url,
                    source_root if source_root.endswith("/") else f"{source_root}/",
                )
                if sourcemap.url
                else source_root
            )
        except (TypeError, ValueError):
            return self._escaped_source_name("[invalid-source-root]", source)
        try:
            root_url = urlsplit(resolved_root)
        except ValueError:
            return self._escaped_source_name("[invalid-source-root]", source)
        if root_url.scheme in {"http", "https"} and root_url.hostname:
            try:
                candidate = urljoin(resolved_root, source)
                candidate_url = urlsplit(candidate)
                root_port = root_url.port or (443 if root_url.scheme == "https" else 80)
                candidate_port = candidate_url.port or (
                    443 if candidate_url.scheme == "https" else 80
                )
            except ValueError:
                return self._escaped_source_name(resolved_root, source)
            root_path = posixpath.normpath(root_url.path or "/")
            candidate_path = posixpath.normpath(candidate_url.path or "/")
            contained = candidate_path == root_path or candidate_path.startswith(
                root_path.rstrip("/") + "/"
            )
            same_origin = (
                candidate_url.scheme.lower() == root_url.scheme.lower()
                and (candidate_url.hostname or "").lower() == root_url.hostname.lower()
                and candidate_port == root_port
            )
            if not same_origin or not contained:
                return self._escaped_source_name(resolved_root, source)
            return urlunsplit(
                (
                    candidate_url.scheme.lower(),
                    candidate_url.netloc,
                    candidate_path,
                    "",
                    "",
                )
            )

        normalized_root = posixpath.normpath("/" + resolved_root.replace("\\", "/").lstrip("/"))
        normalized_source = source.replace("\\", "/")
        candidate_path = posixpath.normpath(f"{normalized_root}/{normalized_source}")
        if candidate_path != normalized_root and not candidate_path.startswith(
            normalized_root.rstrip("/") + "/"
        ):
            return self._escaped_source_name(normalized_root, source)
        return candidate_path

    def get_original_sources(
        self,
        sourcemap: SourceMapInfo,
    ) -> dict[str, str]:
        """
        Extract original source files from source map.

        Args:
            sourcemap: Parsed source map info

        Returns:
            Dict mapping source names to content
        """
        pairs: list[tuple[str, str]] = []

        def collect(source_map: SourceMapInfo) -> None:
            pairs.extend(source_map.supplemental_sources.items())
            for section in source_map.sections:
                collect(section.sourcemap)
            for index, source_name in enumerate(source_map.sources):
                if index >= len(source_map.sources_content):
                    continue
                content = source_map.sources_content[index]
                if content:
                    pairs.append((self._resolve_source_name(source_map, source_name), content))

        collect(sourcemap)
        unique_pairs = sorted(set(pairs))
        digest_pairs = [
            (
                path,
                hashlib.sha256(content.encode("utf-8", "surrogatepass")).hexdigest()[:16],
            )
            for path, content in unique_pairs
        ]
        identities = self._source_identity_keys(digest_pairs)
        return {
            identity: unique_pairs[index][1]
            for index, identity in enumerate(identities)
        }

    def _resolved_source_identities(self, sourcemap: SourceMapInfo) -> list[str]:
        """Return deterministic path+content identities without last-wins collisions."""
        resolved = [self._resolve_source_name(sourcemap, name) for name in sourcemap.sources]
        pairs: list[tuple[str, str]] = []
        for index, path in enumerate(resolved):
            content = (
                sourcemap.sources_content[index]
                if index < len(sourcemap.sources_content)
                else None
            )
            digest = hashlib.sha256((content or "").encode("utf-8", "surrogatepass")).hexdigest()[:16]
            pairs.append((path, digest))

        return self._source_identity_keys(pairs)

    @staticmethod
    def _source_identity_keys(pairs: list[tuple[str, str]]) -> list[str]:
        grouped: dict[str, set[str]] = {}
        for path, digest in pairs:
            grouped.setdefault(path, set()).add(digest)
        identity_by_pair: dict[tuple[str, str], str] = {}
        assigned: dict[str, tuple[str, str]] = {}
        for pair in sorted(set(pairs)):
            path, digest = pair
            candidate = (
                f"{path}#bundleinspector-source={digest}"
                if len(grouped.get(path, ())) > 1
                else path
            )
            collision_index = 0
            while candidate in assigned and assigned[candidate] != pair:
                token = hashlib.sha256(
                    f"{path}\0{digest}\0{collision_index}".encode("utf-8", "surrogatepass")
                ).hexdigest()[:24]
                candidate = f"[source-identity:{token}]"
                collision_index += 1
            assigned[candidate] = pair
            identity_by_pair[pair] = candidate
        return [identity_by_pair[pair] for pair in pairs]

    def decode_mappings(
        self,
        sourcemap: SourceMapInfo,
    ) -> list[list[tuple[int, ...]]]:
        """
        Decode VLQ mappings from source map.

        Returns list of line mappings, where each line is a list of
        segment tuples (generated_column, source_index, original_line,
        original_column, [name_index]).
        """
        mappings = sourcemap.mappings
        if not mappings:
            return []

        lines = []
        for line in mappings.split(";"):
            segments = []
            if line:
                for segment in line.split(","):
                    if segment:
                        decoded = self._decode_vlq(segment)
                        if decoded:
                            segments.append(tuple(decoded))
            lines.append(segments)

        return lines

    def _decode_vlq(self, segment: str) -> list[int]:
        """Decode VLQ-encoded segment."""
        VLQ_BASE = 32
        VLQ_CONTINUATION = 32

        values = []
        shift = 0
        value = 0
        value_chars = 0

        for char in segment:
            digit = self._vlq_char_to_int(char)
            if digit == -1:
                return []
            value_chars += 1
            if value_chars > self.MAX_VLQ_VALUE_CHARS:
                return []

            continuation = digit & VLQ_CONTINUATION
            digit &= VLQ_BASE - 1
            value += digit << shift

            if continuation:
                shift += 5
            else:
                # Sign is in the least significant bit
                if value & 1:
                    value = -(value >> 1)
                else:
                    value = value >> 1

                values.append(value)
                shift = 0
                value = 0
                value_chars = 0

        return values if value_chars == 0 else []

    _VLQ_CHAR_MAP: dict[str, int] = {
        c: i for i, c in enumerate(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        )
    }

    def _vlq_char_to_int(self, char: str) -> int:
        """Convert VLQ character to integer."""
        return self._VLQ_CHAR_MAP.get(char, -1)

    def get_original_position(
        self,
        sourcemap: SourceMapInfo,
        generated_line: int,
        generated_column: int,
    ) -> OriginalPosition | None:
        """
        Get original source position for generated position.

        Args:
            sourcemap: Parsed source map
            generated_line: Line in generated file (1-indexed)
            generated_column: Column in generated file (0-indexed)

        Returns:
            OriginalPosition or None
        """
        if generated_line < 1 or generated_column < 0:
            return None
        if sourcemap.sections:
            target = (generated_line - 1, generated_column)
            selected: SourceMapSection | None = None
            for section in sourcemap.sections:
                if (section.offset_line, section.offset_column) <= target:
                    selected = section
                else:
                    break
            if selected is None:
                return None
            relative_line_zero = generated_line - 1 - selected.offset_line
            relative_column = (
                generated_column - selected.offset_column
                if relative_line_zero == 0
                else generated_column
            )
            if relative_line_zero < 0 or relative_column < 0:
                return None
            return self.get_original_position(
                selected.sourcemap,
                relative_line_zero + 1,
                relative_column,
            )

        lines = self.decode_mappings(sourcemap)

        if generated_line < 1 or generated_line > len(lines):
            return None

        # VLQ values are relative: source_index, original_line,
        # original_column carry across lines; gen_column resets per line.
        # Accumulate from all previous lines first.
        source_index = 0
        original_line = 0
        original_column = 0

        for line_idx in range(generated_line - 1):
            for segment in lines[line_idx]:
                if len(segment) >= 4:
                    source_index += segment[1]
                    original_line += segment[2]
                    original_column += segment[3]

        # Now process the target line
        line_segments = lines[generated_line - 1]
        if not line_segments:
            return None

        gen_column = 0
        best_segment = None

        for segment in line_segments:
            gen_column += segment[0]
            if len(segment) >= 4:
                source_index += segment[1]
                original_line += segment[2]
                original_column += segment[3]

                if gen_column <= generated_column:
                    best_segment = (source_index, original_line, original_column)

        sources = self._resolved_source_identities(sourcemap)
        # Guard non-negative cumulative indices: a malformed relative VLQ map can drive the
        # source index or original line negative, which would wrap to the wrong source /
        # produce a non-positive line, or (sources=None) raise TypeError.
        if best_segment and 0 <= best_segment[0] < len(sources) and best_segment[1] >= 0:
            return OriginalPosition(
                source=sources[best_segment[0]],
                line=best_segment[1] + 1,  # Convert to 1-indexed
                column=max(0, best_segment[2]),
                name=None,
            )

        return None
