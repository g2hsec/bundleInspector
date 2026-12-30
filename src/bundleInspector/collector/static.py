"""
Static HTML-based JS collector.

Extracts JS references from HTML without rendering.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from inspect import isawaitable
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

import httpx
from bs4 import BeautifulSoup

from bundleInspector.collector.base import BaseCollector, resume_document_base_url
from bundleInspector.collector.scope import ScopePolicy, normalize_url
from bundleInspector.config import AuthConfig, CrawlerConfig
from bundleInspector.core.collection_limits import (
    STATIC_SNAPSHOT_MAX_BYTES,
    CollectionLimitPolicy,
)
from bundleInspector.core.dedup import DedupCache
from bundleInspector.core.rate_limiter import RateLimiter, http_retry_delay
from bundleInspector.core.safe_http import (
    RedirectPolicyError,
    ResponseTooLarge,
    UnsafeRequestTarget,
    build_pinned_transport,
    can_form_request,
    get_with_safe_redirects,
    normalized_origin,
    origin_bound_auth_headers,
    response_html_text,
)
from bundleInspector.core.security import is_session_ending_target
from bundleInspector.core.server_info.observer import (
    ServerInfoObserver,
    observe_response_body,
    response_hooks,
)
from bundleInspector.core.text_decode import loads_json_text
from bundleInspector.core.url_utils import safe_urlparse as urlparse
from bundleInspector.core.web_encoding import is_web_encoding_name, web_encoding_name
from bundleInspector.parser.lexical_context import (
    LexicalGoal,
    is_line_terminator,
    line_comment_end,
)
from bundleInspector.storage.models import (
    AssetProvenance,
    JSReference,
    JSReferenceBodyRef,
    LoadMethod,
)

logger = logging.getLogger(__name__)

_REFERENCE_RESUME_VERSION = 2
_LEGACY_RAW_REFERENCE_RESUME_VERSION = 1
_REFERENCE_RESUME_VERSION_KEY = "reference_resume_version"
_COLLECTED_REF_KEYS_KEY = "collected_js_ref_keys"
_MAX_RESUME_REFERENCE_FIELD_LENGTH = 8192
ReferenceBodyKind = Literal["captured_bytes", "inline_utf8"]
ReferenceBodySink = Callable[
    [bytes, str, ReferenceBodyKind],
    Awaitable[JSReferenceBodyRef],
]


def _snapshot_fits(html: str) -> bool:
    """Whether a page's HTML fits the in-flight checkpoint snapshot (UTF-8 bytes)."""
    if len(html) * 4 <= STATIC_SNAPSHOT_MAX_BYTES:
        return True
    if len(html) > STATIC_SNAPSHOT_MAX_BYTES:
        return False
    return len(html.encode("utf-8", "surrogatepass")) <= STATIC_SNAPSHOT_MAX_BYTES


def _session_ending_redirect(url: str) -> str | None:
    """Refuse a page redirect hop whose load would end the scan's session.

    A crawl request carries the configured cookies and auth headers, so a redirect to a logout,
    revocation or account-deletion target is never followed, exactly as such a link is never
    crawled (`_extract_page_links`).
    """
    return "redirect target would end the session" if is_session_ending_target(url) else None


def _reference_content_identity(ref: JSReference) -> str:
    if ref.body_ref is not None:
        kind = (
            "captured"
            if ref.body_ref.kind == "captured_bytes"
            else "inline"
        )
        return f"{kind}:{ref.body_ref.sha256}"
    if ref.captured_content is not None:
        return f"captured:{hashlib.sha256(ref.captured_content).hexdigest()}"
    if ref.inline_content is not None:
        return f"inline:{hashlib.sha256(ref.inline_content.encode('utf-8')).hexdigest()}"
    return "bodyless"


def _reference_resume_identity(ref: JSReference) -> str:
    """Return a stable resource/content/discovery-path identity for resume cursors."""
    fields = (
        DedupCache.resource_url_identity(ref.url),
        _reference_content_identity(ref),
        ref.initiator,
        ref.load_context,
        ref.method.value,
    )
    digest = hashlib.sha256()
    for field in fields:
        encoded = field.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return f"v1:{digest.hexdigest()}"


def _serialize_provenance(item: AssetProvenance) -> dict[str, str]:
    payload = {
        "url": item.url,
        "initiator": item.initiator,
        "load_context": item.load_context,
        "method": item.method.value,
    }
    if item.document_base_url:
        payload["document_base_url"] = item.document_base_url
    return payload


def _deserialize_provenance(payload: Any) -> AssetProvenance | None:
    if not isinstance(payload, dict):
        return None
    url = payload.get("url")
    if (
        not isinstance(url, str)
        or not url.strip()
        or len(url.strip()) > _MAX_RESUME_REFERENCE_FIELD_LENGTH
        or urlparse(url.strip()).scheme not in {"http", "https"}
    ):
        return None
    method_value = payload.get("method", LoadMethod.SCRIPT_TAG.value)
    try:
        method = LoadMethod(method_value)
    except (TypeError, ValueError):
        return None
    initiator = payload.get("initiator", "")
    load_context = payload.get("load_context", "")
    document_base_url = resume_document_base_url(payload, _MAX_RESUME_REFERENCE_FIELD_LENGTH)
    if (
        not isinstance(initiator, str)
        or not isinstance(load_context, str)
        or len(initiator) > _MAX_RESUME_REFERENCE_FIELD_LENGTH
        or len(load_context) > _MAX_RESUME_REFERENCE_FIELD_LENGTH
        or document_base_url is None
    ):
        return None
    return AssetProvenance(
        url=url.strip(),
        initiator=initiator,
        load_context=load_context,
        method=method,
        document_base_url=document_base_url,
    )

# Inline <script> types that hold executable JS (DQ-I01/I05). Empty/absent type defaults to JS.
# Everything else (application/json, importmap, text/template, application/ld+json, ...) is data,
# not analyzable JS, and must not be captured as an asset.
INLINE_JS_SCRIPT_TYPES = frozenset({
    "", "module", "text/javascript", "application/javascript",
    "text/ecmascript", "application/ecmascript", "application/x-javascript",
})

_HTML_SNIFF_LIMIT = 4096
_GENERIC_HTML_SNIFF_TYPES = frozenset({
    "", "text/plain", "application/octet-stream", "binary/octet-stream",
})
_HTML_LEADING_MARKER = re.compile(
    r"^(?:<!--(?:[^-]|-(?!->))*-->\s*)*(?:<!doctype\s+html\b|<html\b|<head\b|<body\b|<script\b)",
    re.IGNORECASE,
)


# Next.js publishes its page -> chunk table at `<assetPrefix>/_next/static/<buildId>/
# _buildManifest.js`. The build id is per deployment, so the path cannot be probed blindly;
# it is read from the document instead (`__NEXT_DATA__`, or a sibling `_ssgManifest.js` tag).
_NEXT_ASSET_MARKER = "/_next/static/"
_NEXT_BUILD_ID_RE = re.compile(r"[A-Za-z0-9._~-]{1,128}")
_NEXT_SSG_MANIFEST_RE = re.compile(r"/_next/static/([A-Za-z0-9._~-]{1,128})/_ssgManifest\.js$")


def _next_build_manifest_url(soup: BeautifulSoup, document_url: str) -> str | None:
    """Return the Next.js build-manifest URL a document's own markup implies, if any."""
    resolution_base = _document_resolution_base(soup, document_url)
    asset_root = ""
    build_id = ""
    for tag in soup.find_all(["script", "link"]):
        reference = _tag_attr_text(tag.get("src") or tag.get("href"))
        if "_next/static/" not in reference:
            continue
        resolved = normalize_url(reference, resolution_base)
        marker = resolved.find(_NEXT_ASSET_MARKER)
        if marker < 0:
            continue
        if not asset_root:
            asset_root = resolved[: marker + len("/_next/")]
        sibling = _NEXT_SSG_MANIFEST_RE.search(urlsplit(resolved).path)
        if sibling is not None and not build_id:
            build_id = sibling.group(1)
    data_tag = soup.find("script", id="__NEXT_DATA__")
    if data_tag is not None:
        try:
            # Page props are arbitrary data: one number with more digits than Python converts
            # must not hide the buildId (`loads_json_text` reads it as JSON.parse does).
            payload = loads_json_text(data_tag.get_text())
        except (ValueError, RecursionError):
            payload = None
        if isinstance(payload, dict):
            declared = payload.get("buildId")
            if isinstance(declared, str) and declared:
                build_id = declared
            prefix = payload.get("assetPrefix")
            if not asset_root and isinstance(prefix, str) and prefix.strip():
                asset_root = normalize_url(prefix.strip().rstrip("/") + "/_next/", resolution_base)
    if build_id in {".", ".."} or not _NEXT_BUILD_ID_RE.fullmatch(build_id):
        return None
    if not asset_root:
        asset_root = normalize_url("/_next/", document_url)
    if not asset_root:
        return None
    return normalize_url(f"static/{build_id}/_buildManifest.js", asset_root) or None


def _is_inline_js_type(script_type: Any) -> bool:
    """True if a <script> tag's `type` marks it as executable JS (or is absent/empty)."""
    return str(script_type or "").strip().lower() in INLINE_JS_SCRIPT_TYPES


def _tag_attr_text(value: Any) -> str:
    """Normalize a BeautifulSoup scalar/list attribute to one textual value."""
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)) and value:
        return str(value[0])
    return ""


def _response_looks_like_html(response: Any) -> bool:
    """Accept HTML MIME or a strongly HTML-looking body under a generic/absent MIME."""
    headers = getattr(response, "headers", {})
    content_type = str(headers.get("content-type", "") or "").split(";", 1)[0].strip().lower()
    if "html" in content_type or content_type == "application/xhtml+xml":
        return True
    if content_type not in _GENERIC_HTML_SNIFF_TYPES:
        return False
    text = response_html_text(response)[0][:_HTML_SNIFF_LIMIT]
    return bool(_HTML_LEADING_MARKER.match(text.lstrip("\ufeff\x00 \t\r\n\f")))


def _response_document_url(response: Any, requested_url: str) -> str:
    """Return the normalized final response URL, falling back to the requested URL."""
    candidate = str(getattr(response, "url", "") or requested_url)
    return normalize_url(candidate) or normalize_url(requested_url) or requested_url


def _document_resolution_base(soup: BeautifulSoup, document_url: str) -> str:
    """Apply the first valid HTML base URL, as required by document base semantics.

    A base a browser's URL parser rejects (a port outside 0-65535 or not numeric, a host such as
    `999.999.999.999` or an `xn--` label that is not valid IDNA) is not valid: a browser keeps
    resolving against the document URL, so a page cannot steer the scanner's relative script
    URLs to addresses no request can reach.
    """
    for tag in soup.find_all("base", href=True):
        href = tag.get("href")
        if not isinstance(href, str) or not href.strip():
            continue
        resolved = normalize_url(href, document_url)
        if resolved and can_form_request(resolved):
            return resolved
    return document_url


def _recorded_document_base(resolution_base: str, document_url: str) -> str:
    """The base URL a reference records for its document: empty when it is the document URL."""
    return "" if resolution_base == document_url else resolution_base


def _can_start_regex_literal(source: str, index: int, lexical_goal: LexicalGoal) -> bool:
    """Use forward lexical context to distinguish a regex literal from division."""
    return lexical_goal.can_start_regex(source, index)


def _skip_space_and_comments(source: str, index: int) -> int:
    """Skip whitespace and comments without consuming strings or code."""
    length = len(source)
    while index < length:
        if source[index].isspace():
            index += 1
            continue
        if source.startswith("//", index):
            index = line_comment_end(source, index + 2)
            continue
        if source.startswith("/*", index):
            close = source.find("*/", index + 2)
            index = length if close < 0 else close + 2
            continue
        break
    return index


def _skip_regex_literal(source: str, index: int) -> int:
    """Advance past one regex literal without crossing an ECMAScript line terminator."""
    cursor = index + 1
    in_class = False
    while cursor < len(source):
        current = source[cursor]
        if is_line_terminator(current):
            return cursor
        if current == "\\":
            if cursor + 1 >= len(source) or is_line_terminator(source[cursor + 1]):
                return cursor + 1
            cursor += 2
            continue
        if current == "[":
            in_class = True
        elif current == "]":
            in_class = False
        elif current == "/" and not in_class:
            cursor += 1
            while cursor < len(source) and source[cursor] in "dgimsuvy":
                cursor += 1
            return cursor
        cursor += 1
    return cursor


def _read_static_js_literal(source: str, index: int) -> tuple[str, int] | None:
    """Read a quoted or interpolation-free template literal at ``index``."""
    if index >= len(source) or source[index] not in "'\"`":
        return None
    quote = source[index]
    value: list[str] = []
    cursor = index + 1
    while cursor < len(source):
        char = source[cursor]
        if char == "\\":
            if cursor + 1 >= len(source):
                return None
            # Preserve the escaped value character. URL normalization does not need to retain
            # JavaScript quote escaping, while path escapes such as `\\x2f` remain visibly static.
            value.append(source[cursor + 1])
            cursor += 2
            continue
        if quote == "`" and char == "$" and cursor + 1 < len(source) and source[cursor + 1] == "{":
            return None
        if char == quote:
            return "".join(value), cursor + 1
        value.append(char)
        cursor += 1
    return None


def _skip_js_literal(source: str, index: int) -> int:
    """Advance past one lexical quote/template even when it is not statically resolvable."""
    if index >= len(source) or source[index] not in "'\"`":
        return index + 1
    quote = source[index]
    cursor = index + 1
    while cursor < len(source):
        if source[cursor] == "\\" and cursor + 1 < len(source):
            cursor += 2
            continue
        if source[cursor] == quote:
            return cursor + 1
        cursor += 1
    return len(source)


def _template_has_interpolation(source: str, index: int) -> bool:
    cursor = index + 1
    while cursor < len(source):
        if source[cursor] == "\\" and cursor + 1 < len(source):
            cursor += 2
            continue
        if source.startswith("${", cursor):
            return True
        if source[cursor] == "`":
            return False
        cursor += 1
    return False


def _mask_template_raw_text(source: str) -> str:
    """Mask interpolated-template raw text while preserving executable `${...}` code."""
    masked = list(source)
    mode = "code"
    expression_depths: list[int] = []
    lexical_goal = LexicalGoal()
    cursor = 0
    while cursor < len(source):
        char = source[cursor]
        if mode == "template":
            if char == "\\" and cursor + 1 < len(source):
                masked[cursor] = masked[cursor + 1] = " "
                cursor += 2
                continue
            if source.startswith("${", cursor):
                masked[cursor] = masked[cursor + 1] = " "
                expression_depths.append(1)
                mode = "code"
                lexical_goal.enter_template_expression()
                cursor += 2
                continue
            masked[cursor] = " "
            if char == "`":
                mode = "code"
                lexical_goal.note_operand()
            cursor += 1
            continue

        if char in "'\"":
            cursor = _skip_js_literal(source, cursor)
            lexical_goal.note_operand()
            continue
        if source.startswith("//", cursor) or source.startswith("/*", cursor):
            cursor = _skip_space_and_comments(source, cursor)
            continue
        if char == "/" and _can_start_regex_literal(source, cursor, lexical_goal):
            cursor = _skip_regex_literal(source, cursor)
            lexical_goal.note_operand()
            continue
        if char == "`":
            if _template_has_interpolation(source, cursor):
                masked[cursor] = " "
                mode = "template"
                cursor += 1
            else:
                cursor = _skip_js_literal(source, cursor)
                lexical_goal.note_operand()
            continue
        if expression_depths and char == "{":
            expression_depths[-1] += 1
        elif expression_depths and char == "}":
            expression_depths[-1] -= 1
            if expression_depths[-1] == 0:
                expression_depths.pop()
                masked[cursor] = " "
                mode = "template"
                lexical_goal.note_operand()
                cursor += 1
                continue
        lexical_goal.observe_code_char(source, cursor)
        cursor += 1
    return "".join(masked)


def _iter_static_dependencies(source: str) -> Iterator[str]:
    """Yield statically resolvable import()/import/require specifiers in source order."""
    source = _mask_template_raw_text(source)
    cursor = 0
    length = len(source)
    lexical_goal = LexicalGoal()
    while cursor < length:
        char = source[cursor]
        if source.startswith("//", cursor):
            cursor = _skip_space_and_comments(source, cursor)
            continue
        if source.startswith("/*", cursor):
            cursor = _skip_space_and_comments(source, cursor)
            continue
        if char in "'\"`":
            literal = _read_static_js_literal(source, cursor)
            cursor = literal[1] if literal else _skip_js_literal(source, cursor)
            lexical_goal.note_operand()
            continue
        if char == "/" and _can_start_regex_literal(source, cursor, lexical_goal):
            cursor = _skip_regex_literal(source, cursor)
            lexical_goal.note_operand()
            continue
        if not (char.isalpha() or char in "_$"):
            lexical_goal.observe_code_char(source, cursor)
            cursor += 1
            continue

        start = cursor
        lexical_goal.observe_code_char(source, cursor)
        cursor += 1
        while cursor < length and (source[cursor].isalnum() or source[cursor] in "_$"):
            cursor += 1
        token = source[start:cursor]
        if token not in {"import", "require", "from"}:
            continue

        argument = _skip_space_and_comments(source, cursor)
        if argument < length and source[argument] == "(":
            argument = _skip_space_and_comments(source, argument + 1)
        elif token in {"import", "from"}:
            # Side-effect import: `import "./setup.js"`.
            pass
        else:
            continue
        literal = _read_static_js_literal(source, argument)
        if literal is not None:
            yield literal[0]


def _serialize_reference(ref: JSReference) -> dict[str, Any]:
    """Serialize a discovered JS reference into resume-friendly state."""
    payload: dict[str, Any] = {"url": ref.url}
    if ref.initiator:
        payload["initiator"] = ref.initiator
    if ref.load_context:
        payload["load_context"] = ref.load_context
    if ref.document_base_url:
        payload["document_base_url"] = ref.document_base_url
    if ref.method != LoadMethod.SCRIPT_TAG:
        payload["method"] = ref.method.value
    if ref.headers:
        payload["headers"] = dict(ref.headers)
    if ref.script_encoding is not None:
        payload["script_encoding"] = ref.script_encoding
    if ref.module_script:
        payload["module_script"] = True
    if ref.inline_content is not None:
        # DQ-I01: an inline-script ref has no fetchable URL; without round-tripping the body,
        # a resumed inline ref would try to download its synthetic URL and be lost.
        payload["inline_content"] = ref.inline_content
    if ref.body_ref is not None:
        payload["body_ref"] = ref.body_ref.model_dump(mode="json")
    if ref.provenance:
        payload["provenance"] = [
            _serialize_provenance(item)
            for item in ref.provenance
        ]
    return payload


def _deserialize_reference(payload: Any) -> JSReference | None:
    """Restore a serialized JS reference from resume state."""
    if not isinstance(payload, dict):
        return None
    url = payload.get("url")
    if (
        not isinstance(url, str)
        or not url.strip()
        or len(url.strip()) > _MAX_RESUME_REFERENCE_FIELD_LENGTH
        or urlparse(url.strip()).scheme not in {"http", "https"}
    ):
        return None
    method_value = payload.get("method", LoadMethod.SCRIPT_TAG.value)
    try:
        method = LoadMethod(method_value)
    except ValueError:
        method = LoadMethod.SCRIPT_TAG
    headers = payload.get("headers")
    inline_content = payload.get("inline_content")
    body_ref_payload = payload.get("body_ref")
    body_ref: JSReferenceBodyRef | None = None
    if body_ref_payload is not None:
        try:
            body_ref = JSReferenceBodyRef.model_validate(body_ref_payload)
        except (TypeError, ValueError):
            return None
        if isinstance(inline_content, str):
            return None
    provenance_payload = payload.get("provenance", [])
    provenance = (
        [
            item
            for item in (
                _deserialize_provenance(candidate)
                for candidate in provenance_payload
            )
            if item is not None
        ]
        if isinstance(provenance_payload, list)
        else []
    )
    script_encoding = payload.get("script_encoding")
    return JSReference(
        url=url.strip(),
        initiator=payload.get("initiator", "") if isinstance(payload.get("initiator"), str) else "",
        load_context=payload.get("load_context", "") if isinstance(payload.get("load_context"), str) else "",
        document_base_url=resume_document_base_url(payload, _MAX_RESUME_REFERENCE_FIELD_LENGTH) or "",
        method=method,
        headers=dict(headers) if isinstance(headers, dict) else {},
        script_encoding=(
            script_encoding
            if is_web_encoding_name(script_encoding) and script_encoding != "UTF-8"
            else None
        ),
        module_script=payload.get("module_script") is True,
        inline_content=inline_content if isinstance(inline_content, str) else None,
        body_ref=body_ref,
        provenance=provenance,
    )


def _is_module_script_type(value: Any) -> bool:
    """Whether a ``<script type>`` value makes the element a module script (HTML: ASCII case-insensitive)."""
    return _tag_attr_text(value).strip("\t\n\f\r ").lower() == "module"


def _element_script_encoding(charset: Any, document_encoding: str | None) -> str | None:
    """The encoding a classic script element supplies (its ``charset``, else its document's).

    None when that is UTF-8 or unknown (the default decoding), so a UTF-8 page leaves every
    reference unchanged.
    """
    encoding = web_encoding_name(_tag_attr_text(charset)) if charset is not None else None
    if encoding is None:
        encoding = document_encoding if is_web_encoding_name(document_encoding) else None
    return None if encoding in (None, "UTF-8") else encoding


class StaticCollector(BaseCollector):
    """
    Collect JS references by parsing HTML statically.

    This is Tier A collection - fast but may miss dynamically loaded JS.
    """

    name = "static"

    def __init__(
        self,
        crawler_config: CrawlerConfig,
        auth_config: AuthConfig | None = None,
        flat_credential_origins: frozenset[tuple[str, str, int]] | None = None,
        *,
        rate_limiter: RateLimiter | None = None,
        body_sink: ReferenceBodySink | None = None,
    ):
        self.config = crawler_config
        self.auth = auth_config or AuthConfig()
        # Origins the run-wide flat credentials were established for. `None` keeps the legacy
        # behaviour of applying them to whatever origin this collector visits; the orchestrator
        # passes the run's scope so the crawl lanes withhold exactly what the request path does.
        self._flat_credential_origins = flat_credential_origins
        self.rate_limiter = rate_limiter
        self._body_sink = body_sink
        self._client: httpx.AsyncClient | None = None
        self._auth_origins: set[tuple[str, str, int]] = set()
        # F-05: the scan's limit policy (shared bypass ledger); without one the collector judges
        # with a policy of its own crawler configuration and the scope it is given.
        self._limit_policy: CollectionLimitPolicy | None = None
        self._response_observer: ServerInfoObserver | None = None

    def bind_response_observer(self, observer: ServerInfoObserver) -> None:
        """Report every response of this collector to the scan's server information."""
        self._response_observer = observer

    def bind_limit_policy(self, policy: CollectionLimitPolicy) -> None:
        """Use the scan's limit policy for every request of this collector."""
        self._limit_policy = policy

    def _limits_for(self, scope: ScopePolicy) -> CollectionLimitPolicy:
        if self._limit_policy is not None:
            return self._limit_policy.bind_scope(scope)
        return CollectionLimitPolicy(self.config, scope)

    async def _seal_reference_body(self, ref: JSReference) -> JSReference:
        """Persist a raw inline body before any resumable cursor can publish it."""
        if ref.body_ref is not None or self._body_sink is None:
            return ref
        if ref.inline_content is None:
            return ref
        content = ref.inline_content.encode("utf-8")
        descriptor = await self._body_sink(
            content,
            ref.url,
            "inline_utf8",
        )
        if (
            descriptor.kind != "inline_utf8"
            or descriptor.plaintext_size != len(content)
            or descriptor.sha256 != hashlib.sha256(content).hexdigest()
        ):
            raise ValueError("body sink returned a mismatched inline descriptor")
        return ref.model_copy(
            update={
                "inline_content": None,
                "body_ref": descriptor,
            },
            deep=True,
        )

    async def setup(self) -> None:
        """Initialize HTTP client."""
        headers = {
            "User-Agent": self.config.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        }

        self._client = httpx.AsyncClient(
            headers=headers,
            timeout=self.config.request_timeout,
            follow_redirects=False,
            max_redirects=self.config.max_redirects,
            transport=build_pinned_transport(max_connections=self.config.max_concurrent),
            trust_env=False,
            **response_hooks(self._response_observer, "static"),
        )

    async def teardown(self) -> None:
        """Close HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None

    def _bind_auth_origin(self, url: str) -> None:
        origin = normalized_origin(url)
        self._auth_origins = {origin} if origin is not None else set()
        # Resolved per origin for the same reason the headless lane does it: with
        # `auth.per_origin` configured the flat fields are empty, and reading them crawled
        # every site unauthenticated.
        self._bound_credentials = (
            None
            if origin is None
            else self.auth.collector_credentials_for(
                origin, flat_origins=self._flat_credential_origins
            )
        )

    def _request_headers(self, url: str) -> dict[str, str]:
        credentials = self._bound_credentials
        if credentials is None:
            return {}
        return origin_bound_auth_headers(
            url,
            self._auth_origins,
            credentials.get_auth_headers(),
            credentials.request_cookies(),
        )

    async def _request(self, url: str, scope: ScopePolicy) -> httpx.Response:
        client = self._client
        if client is None:
            raise RuntimeError("StaticCollector must be set up before requesting a page")
        attempts = max(0, self.config.max_retries) + 1
        limits = self._limits_for(scope)
        for attempt in range(attempts):
            try:
                response = await get_with_safe_redirects(
                    client,
                    url,
                    follow_redirects=self.config.follow_redirects,
                    max_redirects=self.config.max_redirects,
                    is_allowed=scope.is_allowed,
                    headers_for_url=self._request_headers,
                    before_request=self.rate_limiter.acquire if self.rate_limiter else None,
                    max_response_bytes=self.config.max_file_size,
                    redirect_refusal=_session_ending_redirect,
                    limits=limits,
                )
            except (UnsafeRequestTarget, ResponseTooLarge, httpx.TooManyRedirects):
                raise
            except httpx.RequestError:
                await self._record_rate_feedback("record_error", url, 0)
                if attempt + 1 >= attempts:
                    raise
                await asyncio.sleep(max(0.0, self.config.retry_delay))
                continue

            feedback_url = str(getattr(response, "url", "") or url)
            if self._is_transient_http_status(response.status_code):
                await self._record_rate_feedback("record_error", feedback_url, response.status_code)
                if attempt + 1 < attempts:
                    if response.status_code in {429, 503} and limits.unbounded(url):
                        limits.record_bypass("throttle_retry", url, 1)
                    await response.aclose()
                    await asyncio.sleep(http_retry_delay(
                        response.status_code, response.headers.get("retry-after"), attempt,
                        self.config.retry_delay,
                    ))
                    continue
            else:
                await self._record_rate_feedback("record_success", feedback_url)
            return response
        raise RuntimeError("static request retry loop exhausted without a response")

    async def _record_rate_feedback(self, method: str, *args: Any) -> None:
        limiter_method = getattr(self.rate_limiter, method, None)
        if callable(limiter_method):
            result = limiter_method(*args)
            if isawaitable(result):
                await result

    async def collect(
        self,
        url: str,
        scope: ScopePolicy,
    ) -> AsyncIterator[JSReference]:
        """
        Collect JS references from HTML page.

        Args:
            url: Page URL to parse
            scope: Scope policy

        Yields:
            JSReference for each discovered JS file
        """
        if not self._client:
            await self.setup()
        client = self._client
        if client is None:
            return
        self._bind_auth_origin(url)

        try:
            response = await self._request(url, scope)
            observe_response_body(self._response_observer, "static", response)
            if self._is_redirect_http_status(response.status_code):
                self._record_terminal_failure(
                    url,
                    f"HTTP {response.status_code} redirect response was not followed",
                    "static_redirect_not_followed",
                    response.status_code,
                )
                return
            response.raise_for_status()
        except UnsafeRequestTarget as e:
            logger.warning("Blocked unsafe static request %s: %s", e.url, e.reason)
            self._record_terminal_failure(
                e.url,
                e.reason,
                "static_request_policy_blocked",
            )
            return
        except ResponseTooLarge as e:
            logger.warning("Static response exceeded body limit for %s", e.url)
            self._record_terminal_failure(
                e.url,
                "response exceeded configured decoded-body limit",
                "static_response_too_large",
            )
            return
        except httpx.TooManyRedirects as exc:
            logger.warning("Static request exceeded redirect limit for %s", url)
            self._record_terminal_failure(
                url,
                exc.reason if isinstance(exc, RedirectPolicyError) else "redirect limit exceeded",
                "static_redirect_limit_exceeded",
            )
            return
        except httpx.HTTPStatusError as e:
            status = e.response.status_code
            logger.warning(f"HTTP error fetching {url}: {status}")
            if self._is_transient_http_status(status):
                self._record_retryable_failure(url, f"HTTP {status}", status)  # DQ-C06
            else:
                self._record_terminal_failure(
                    url,
                    f"HTTP {status}",
                    "static_http_terminal",
                    status,
                )
            return
        except httpx.RequestError as e:
            logger.warning(f"Request error fetching {url}: {e}")
            self._record_retryable_failure(url, f"request error: {type(e).__name__}")  # DQ-C06
            return

        if not _response_looks_like_html(response):
            return

        html, document_encoding = response_html_text(response)
        soup = BeautifulSoup(html, "lxml")
        document_url = _response_document_url(response, url)

        # Retain distinct discovery paths even when script and preload tags name one resource.
        seen_refs: set[str] = set()

        # Collect from script tags (includes inline script dynamic imports)
        async for ref in self._collect_script_tags(
            soup, document_url, scope, document_encoding=document_encoding,
        ):
            ref_key = _reference_resume_identity(ref)
            if ref_key in seen_refs:
                continue
            seen_refs.add(ref_key)
            yield ref

        # Collect from preload links
        async for ref in self._collect_preload_links(
            soup, document_url, scope, document_encoding=document_encoding,
        ):
            ref_key = _reference_resume_identity(ref)
            if ref_key in seen_refs:
                continue
            seen_refs.add(ref_key)
            yield ref

        for ref in self._collect_framework_manifests(soup, document_url, scope):
            ref_key = _reference_resume_identity(ref)
            if ref_key in seen_refs:
                continue
            seen_refs.add(ref_key)
            yield ref

    async def _collect_script_tags(
        self,
        soup: BeautifulSoup,
        base_url: str,
        scope: ScopePolicy,
        *,
        document_encoding: str | None = None,
    ) -> AsyncIterator[JSReference]:
        """Extract JS from script tags.

        ``document_encoding`` is the encoding the document was decoded with: a classic script
        without a ``charset`` attribute inherits it (FIX-RX3, WHATWG script decoding).
        """
        document_url = base_url
        resolution_base = _document_resolution_base(soup, document_url)
        document_base_url = _recorded_document_base(resolution_base, document_url)
        for i, script in enumerate(soup.find_all("script")):
            src = _tag_attr_text(script.get("src"))

            if src:
                # External script ??<script src> always loads JS by definition,
                # so we skip the is_js_url() check here
                full_url = normalize_url(src, resolution_base)

                if full_url and scope.is_allowed(full_url):
                    module_script = _is_module_script_type(script.get("type"))
                    yield JSReference(
                        url=full_url,
                        initiator=document_url,
                        load_context=document_url,
                        document_base_url=document_base_url,
                        method=LoadMethod.SCRIPT_TAG,
                        script_encoding=(
                            None
                            if module_script
                            else _element_script_encoding(
                                script.get("charset"), document_encoding,
                            )
                        ),
                        module_script=module_script,
                    )
            else:
                # Inline script - extract any dynamic import URLs
                content = script.string
                if content:
                    async for ref in self._extract_dynamic_imports(
                        str(content), resolution_base, scope, initiator_url=document_url
                    ):
                        # Only set INLINE if method is still the default;
                        # _extract_dynamic_imports may have set DYNAMIC_IMPORT
                        if ref.method == LoadMethod.SCRIPT_TAG:
                            ref.method = LoadMethod.INLINE
                        ref.document_base_url = document_base_url
                        yield ref

                # DQ-I01: capture the inline body as an analyzable asset so endpoints/secrets/sinks
                # in inline JS are no longer missed. get_text() handles multi-child scripts where
                # .string is None. The synthetic URL uses a query marker (not a #fragment, which the
                # dedup normalizer strips -> would collapse every inline script of a page to one).
                if _is_inline_js_type(script.get("type")):
                    body = script.get_text()
                    if body and body.strip():
                        ref = JSReference(
                            url=self._inline_asset_url(document_url, i, body),
                            initiator=document_url,
                            load_context=document_url,
                            document_base_url=document_base_url,
                            method=LoadMethod.INLINE,
                            inline_content=body,
                        )
                        yield await self._seal_reference_body(ref)

    @staticmethod
    def _inline_asset_url(base_url: str, index: int, body: str) -> str:
        """Synthetic, dedup-stable URL for an inline <script> (DQ-I01). A query marker survives the
        dedup normalizer (which drops fragments and would otherwise collapse all inline scripts of a
        page to one); the page host is preserved so first-party/scope classification is correct.
        The body hash disambiguates two DIFFERENT inline scripts whose page paths normalize together
        in the dedup cache (e.g. /a and /a/, which DedupCache._normalize_url rstrips to one path) --
        without it, the later, distinct-content script is silently dropped (INV-02). Identical bodies
        still collapse, matching external-asset content dedup."""
        parts = urlsplit(base_url)
        body_hash = hashlib.sha1(body.encode("utf-8", "replace")).hexdigest()[:8]
        marker = f"__bi_inline={index}&__bi_h={body_hash}"
        query = f"{parts.query}&{marker}" if parts.query else marker
        return urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))

    async def _collect_preload_links(
        self,
        soup: BeautifulSoup,
        base_url: str,
        scope: ScopePolicy,
        *,
        document_encoding: str | None = None,
    ) -> AsyncIterator[JSReference]:
        """Extract JS from preload/modulepreload links.

        A classic-script preload decodes with the document's encoding (``document_encoding``);
        a modulepreload is a module script (UTF-8).
        """
        document_url = base_url
        resolution_base = _document_resolution_base(soup, document_url)
        document_base_url = _recorded_document_base(resolution_base, document_url)
        for link in soup.find_all("link"):
            raw_rel = link.get("rel")
            if isinstance(raw_rel, str):
                rel = [raw_rel]
            elif isinstance(raw_rel, (list, tuple)):
                rel = [str(item) for item in raw_rel]
            else:
                rel = []
            # HTML link `rel` / `as` tokens are case-insensitive; lowercase so capitalized
            # variants (rel="Preload", as="Script") are not missed.
            rel = [str(r).lower() for r in rel]

            href = _tag_attr_text(link.get("href"))
            as_value = str(link.get("as", "") or "").lower()

            if not href:
                continue

            full_url = normalize_url(href, resolution_base)

            # Check for preload with as=script
            # as="script" explicitly declares the resource as JS, no extension check needed
            if "preload" in rel and as_value == "script":
                if scope.is_allowed(full_url):
                    yield JSReference(
                        url=full_url,
                        initiator=document_url,
                        load_context=document_url,
                        document_base_url=document_base_url,
                        method=LoadMethod.PRELOAD,
                        script_encoding=_element_script_encoding(None, document_encoding),
                    )

            # Check for modulepreload (inherently JS modules)
            elif "modulepreload" in rel:
                if scope.is_allowed(full_url):
                    yield JSReference(
                        url=full_url,
                        initiator=document_url,
                        load_context=document_url,
                        document_base_url=document_base_url,
                        method=LoadMethod.MODULE_PRELOAD,
                    )

    def _collect_framework_manifests(
        self,
        soup: BeautifulSoup,
        base_url: str,
        scope: ScopePolicy,
    ) -> Iterator[JSReference]:
        """Yield build manifests whose URL is implied by the document itself.

        Only a URL derived from the page's own markup is produced - never a guessed path - and
        it is downloaded and parsed like any other script reference.
        """
        manifest_url = _next_build_manifest_url(soup, base_url)
        if manifest_url and scope.is_allowed(manifest_url):
            yield JSReference(
                url=manifest_url,
                initiator=base_url,
                load_context=base_url,
                document_base_url=_recorded_document_base(
                    _document_resolution_base(soup, base_url), base_url,
                ),
                method=LoadMethod.MANIFEST,
            )

    async def _extract_dynamic_imports(
        self,
        content: str,
        base_url: str,
        scope: ScopePolicy,
        initiator_url: str | None = None,
    ) -> AsyncIterator[JSReference]:
        """Extract dynamic import URLs from JS content."""
        initiator = initiator_url or base_url
        seen: set[str] = set()
        for url in _iter_static_dependencies(content):
            if not url.startswith((".", "/", "http://", "https://")):
                continue
            full_url = normalize_url(url, base_url)
            if full_url and full_url not in seen and scope.is_allowed(full_url):
                seen.add(full_url)
                yield JSReference(
                    url=full_url,
                    initiator=initiator,
                    load_context=initiator,
                    method=LoadMethod.DYNAMIC_IMPORT,
                )


class MultiPageStaticCollector(BaseCollector):
    """
    Multi-page static collector that crawls multiple pages.
    """

    name = "static_crawler"

    def __init__(
        self,
        crawler_config: CrawlerConfig,
        auth_config: AuthConfig | None = None,
        flat_credential_origins: frozenset[tuple[str, str, int]] | None = None,
        *,
        rate_limiter: RateLimiter | None = None,
        body_sink: ReferenceBodySink | None = None,
    ):
        self.config = crawler_config
        self.auth = auth_config or AuthConfig()
        # Origins the run-wide flat credentials were established for. `None` keeps the legacy
        # behaviour of applying them to whatever origin this collector visits; the orchestrator
        # passes the run's scope so the crawl lanes withhold exactly what the request path does.
        self._flat_credential_origins = flat_credential_origins
        self._collector = StaticCollector(
            crawler_config,
            auth_config,
            flat_credential_origins=flat_credential_origins,
            rate_limiter=rate_limiter,
            body_sink=body_sink,
        )
        self._visited_urls: set[str] = set()
        self._collected_js: set[str] = set()
        self._collected_ref_keys: set[str] = set()
        self._legacy_url_only_collection = False
        self._pending_pages: list[tuple[str, int]] = []
        self._pending_page_index = 0
        self._inflight_page: tuple[str, int] | None = None
        self._inflight_html: str | None = None
        self._inflight_document_url: str | None = None
        self._inflight_document_encoding: str | None = None
        self._inflight_refs: list[JSReference] = []
        self._inflight_ref_index: int = 0
        self._inflight_refs_complete: bool = False
        self._inflight_links: list[str] = []
        self._inflight_link_index: int = 0
        self._inflight_links_complete: bool = False
        self._inflight_retryable_failure = False
        self._resume_loaded = False
        self._progress_event_count = 0
        self._progress_published_event_count = 0
        self.on_page_complete: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None

    def bind_limit_policy(self, policy: CollectionLimitPolicy) -> None:
        """Use the scan's limit policy for every page request."""
        self._collector.bind_limit_policy(policy)

    def bind_response_observer(self, observer: ServerInfoObserver) -> None:
        """Report every page response to the scan's server information."""
        self._collector.bind_response_observer(observer)

    async def setup(self) -> None:
        await self._collector.setup()

    async def teardown(self) -> None:
        await self._collector.teardown()

    async def collect(
        self,
        url: str,
        scope: ScopePolicy,
    ) -> AsyncIterator[JSReference]:
        """
        Crawl pages and collect JS references.
        """
        if not self._resume_loaded:
            self._visited_urls.clear()
            self._collected_js.clear()
            self._collected_ref_keys.clear()
            self._legacy_url_only_collection = False
            self._pending_pages = [(url, 0)]
            self._pending_page_index = 0
            self._inflight_page = None
            self._inflight_html = None
            self._inflight_document_url = None
            self._inflight_document_encoding = None
            self._inflight_refs = []
            self._inflight_ref_index = 0
            self._inflight_refs_complete = False
            self._inflight_links = []
            self._inflight_link_index = 0
            self._inflight_links_complete = False
            self._inflight_retryable_failure = False
            self._progress_event_count = 0
            self._progress_published_event_count = 0
        elif (
            self._pending_page_index >= len(self._pending_pages)
            and normalize_url(url) not in self._visited_urls
        ):
            self._pending_pages = [(url, 0)]
            self._pending_page_index = 0

        self._resume_loaded = False
        self._collector._bind_auth_origin(url)

        while self._pending_page_index < len(self._pending_pages):
            if not self.config.admits_page(len(self._visited_urls)):
                pending_count = len(self._pending_pages) - self._pending_page_index
                self._record_cap_event(
                    code="static_max_pages_reached",
                    url=url,
                    discovered=len(self._visited_urls) + pending_count,
                    retained=len(self._visited_urls),
                    dropped=pending_count,
                    resumable=False,
                )
                await self._notify_page_complete(force=True)
                return
            page_url, depth = self._pending_pages[self._pending_page_index]
            self._pending_page_index += 1
            self._inflight_page = (page_url, depth)
            self._inflight_retryable_failure = False
            if not self._inflight_refs:
                self._inflight_ref_index = 0
                self._inflight_refs_complete = False
            if not self._inflight_links and not self._inflight_links_complete:
                self._inflight_link_index = 0
            async for ref in self._crawl_page(page_url, scope, depth=depth):
                yield ref
            if self._inflight_retryable_failure:
                await self._notify_page_complete(force=True)
                return
            self._inflight_page = None
            self._inflight_html = None
            self._inflight_document_url = None
            self._inflight_document_encoding = None
            self._inflight_refs = []
            self._inflight_ref_index = 0
            self._inflight_refs_complete = False
            self._inflight_links = []
            self._inflight_link_index = 0
            self._inflight_links_complete = False
        self._pending_pages = []
        self._pending_page_index = 0
        await self._notify_page_complete(force=True)

    def load_resume_state(self, state: dict[str, Any]) -> None:
        """Load persisted crawl state for resuming a partial multipage crawl."""
        self._visited_urls = {
            normalized
            for normalized in (
                normalize_url(url)
                for url in state.get("visited_urls", [])
                if isinstance(url, str)
            )
            if normalized
        }
        self._collected_js = {
            url.strip()
            for url in state.get("collected_js_urls", [])
            if isinstance(url, str) and url.strip()
        }
        raw_resume_version = state.get(_REFERENCE_RESUME_VERSION_KEY)
        known_resume_version = raw_resume_version == _REFERENCE_RESUME_VERSION
        legacy_raw_resume_version = (
            raw_resume_version == _LEGACY_RAW_REFERENCE_RESUME_VERSION
        )
        resume_frontier_is_trusted = (
            known_resume_version
            or legacy_raw_resume_version
            or raw_resume_version is None
        )
        raw_ref_keys = state.get(_COLLECTED_REF_KEYS_KEY)
        self._collected_ref_keys = {
            key
            for key in raw_ref_keys
            if isinstance(key, str)
            and re.fullmatch(r"v1:[0-9a-f]{64}", key)
        } if (
            (known_resume_version or legacy_raw_resume_version)
            and isinstance(raw_ref_keys, list)
        ) else set()
        self._legacy_url_only_collection = raw_resume_version is None
        if raw_resume_version is not None and not resume_frontier_is_trusted:
            self._record_retryable_failure(
                "",
                "unsupported static reference resume version",
            )
            self._visited_urls.clear()
            self._collected_js.clear()
        self._pending_pages = []
        self._pending_page_index = 0
        if resume_frontier_is_trusted:
            for item in state.get("pending_pages", []):
                if not isinstance(item, dict):
                    continue
                url = item.get("url")
                depth = item.get("depth", 0)
                normalized = normalize_url(url) if isinstance(url, str) else None
                if not normalized or normalized in self._visited_urls:
                    continue
                try:
                    page_depth = int(depth)
                except (TypeError, ValueError):
                    page_depth = 0
                self._pending_pages.append((normalized, page_depth))
        self._inflight_page = None
        self._inflight_html = None
        self._inflight_document_url = None
        self._inflight_document_encoding = None
        self._inflight_refs = []
        self._inflight_ref_index = 0
        self._inflight_refs_complete = False
        self._inflight_links = []
        self._inflight_link_index = 0
        self._inflight_links_complete = False
        self._inflight_retryable_failure = False
        inflight = (
            state.get("inflight_page")
            if resume_frontier_is_trusted
            else None
        )
        if isinstance(inflight, dict):
            inflight_url = inflight.get("url")
            inflight_depth = inflight.get("depth", 0)
            normalized = normalize_url(inflight_url) if isinstance(inflight_url, str) else None
            if normalized:
                try:
                    page_depth = int(inflight_depth)
                except (TypeError, ValueError):
                    page_depth = 0
                self._visited_urls.discard(normalized)
                self._pending_pages = [
                    item
                    for item in self._pending_pages
                    if item[0] != normalized
                ]
                self._pending_pages.insert(0, (normalized, page_depth))
                self._inflight_page = (normalized, page_depth)
                html_snapshot = inflight.get("html_snapshot")
                if isinstance(html_snapshot, str):
                    self._inflight_html = html_snapshot
                document_url = inflight.get("document_url")
                if isinstance(document_url, str):
                    self._inflight_document_url = normalize_url(document_url) or None
                document_encoding = inflight.get("document_encoding")
                if is_web_encoding_name(document_encoding):
                    self._inflight_document_encoding = str(document_encoding)
                try:
                    raw_ref_index = max(
                        0,
                        int(inflight.get("next_ref_index", 0)),
                    )
                except (TypeError, ValueError):
                    raw_ref_index = 0
                raw_inflight_refs = inflight.get("discovered_refs", [])
                restored_ref_index = 0
                invalid_body_descriptor = False
                if isinstance(raw_inflight_refs, list):
                    for position, item in enumerate(raw_inflight_refs):
                        ref = _deserialize_reference(item)
                        if ref is None:
                            if (
                                isinstance(item, dict)
                                and item.get("body_ref") is not None
                            ):
                                invalid_url = item.get("url")
                                self._record_retryable_failure(
                                    (
                                        invalid_url
                                        if isinstance(invalid_url, str)
                                        and len(invalid_url)
                                        <= _MAX_RESUME_REFERENCE_FIELD_LENGTH
                                        else ""
                                    ),
                                    (
                                        "invalid static reference body descriptor "
                                        "requires page replay"
                                    ),
                                )
                                invalid_body_descriptor = True
                                break
                            continue
                        self._inflight_refs.append(ref)
                        if position < raw_ref_index:
                            restored_ref_index += 1
                self._inflight_ref_index = min(
                    restored_ref_index,
                    len(self._inflight_refs),
                )
                self._inflight_refs_complete = (
                    bool(inflight.get("refs_complete"))
                    and not invalid_body_descriptor
                )
                try:
                    raw_link_index = max(
                        0,
                        int(inflight.get("next_link_index", 0)),
                    )
                except (TypeError, ValueError):
                    raw_link_index = 0
                raw_inflight_links = inflight.get("discovered_links", [])
                restored_link_index = 0
                if isinstance(raw_inflight_links, list):
                    for position, link in enumerate(raw_inflight_links):
                        if not isinstance(link, str):
                            continue
                        normalized_link = normalize_url(link)
                        if not normalized_link:
                            continue
                        self._inflight_links.append(normalized_link)
                        if position < raw_link_index:
                            restored_link_index += 1
                self._inflight_link_index = min(
                    restored_link_index,
                    len(self._inflight_links),
                )
                self._inflight_links_complete = (
                    bool(inflight.get("links_complete"))
                    or bool(self._inflight_links)
                    or self._inflight_link_index > 0
                )
        self._progress_event_count = 0
        self._progress_published_event_count = 0
        self._resume_loaded = True

    def export_resume_state(self) -> dict[str, Any]:
        """Export the current multipage crawl state."""
        collected_ref_keys = set(self._collected_ref_keys)
        collected_urls = set(self._collected_js)
        for ref in self._inflight_refs[: self._inflight_ref_index]:
            collected_ref_keys.add(_reference_resume_identity(ref))
            collected_urls.add(ref.url)
        state = {
            _REFERENCE_RESUME_VERSION_KEY: _REFERENCE_RESUME_VERSION,
            "visited_urls": sorted(self._visited_urls),
            "collected_js_urls": sorted(collected_urls),
            _COLLECTED_REF_KEYS_KEY: sorted(collected_ref_keys),
            "pending_pages": [
                {"url": page_url, "depth": depth}
                for page_url, depth in self._pending_pages[self._pending_page_index:]
            ],
        }
        if self._inflight_page:
            inflight_state = {
                "url": self._inflight_page[0],
                "depth": self._inflight_page[1],
            }
            if self._inflight_html is not None and _snapshot_fits(self._inflight_html):
                # A page beyond the snapshot bound is fetched again on resume instead: its HTML
                # would not fit the checkpoint envelope (F-05 §7.3).
                inflight_state["html_snapshot"] = self._inflight_html
            if self._inflight_document_url:
                inflight_state["document_url"] = self._inflight_document_url
            if self._inflight_document_encoding not in (None, "UTF-8"):
                inflight_state["document_encoding"] = self._inflight_document_encoding
            if self._inflight_refs or self._inflight_ref_index or self._inflight_refs_complete:
                inflight_state["discovered_refs"] = [
                    _serialize_reference(ref)
                    for ref in self._inflight_refs
                ]
                inflight_state["next_ref_index"] = self._inflight_ref_index
                inflight_state["refs_complete"] = self._inflight_refs_complete
            if self._inflight_links or self._inflight_link_index or self._inflight_links_complete:
                inflight_state["discovered_links"] = list(self._inflight_links)
                inflight_state["next_link_index"] = self._inflight_link_index
                inflight_state["links_complete"] = self._inflight_links_complete
            state["inflight_page"] = inflight_state
        return state

    async def _notify_page_complete(self, *, force: bool = False) -> None:
        """Publish page-level crawl progress when a callback is configured."""
        if not self.on_page_complete:
            return
        if not force:
            self._progress_event_count += 1
            if self._progress_event_count & (self._progress_event_count - 1):
                return
        if (
            not force
            and self._progress_published_event_count == self._progress_event_count
        ):
            return
        result = self.on_page_complete(self.export_resume_state())
        if isawaitable(result):
            await result
        self._progress_published_event_count = self._progress_event_count

    def _ref_was_collected(self, ref: JSReference) -> bool:
        if _reference_resume_identity(ref) in self._collected_ref_keys:
            return True
        return (
            self._legacy_url_only_collection
            and ref.inline_content is None
            and ref.captured_content is None
            and ref.body_ref is None
            and ref.url in self._collected_js
        )

    def _mark_ref_collected(self, ref: JSReference) -> None:
        self._collected_js.add(ref.url)
        self._collected_ref_keys.add(_reference_resume_identity(ref))

    async def _yield_inflight_ref_suffix(self) -> AsyncIterator[JSReference]:
        while self._inflight_ref_index < len(self._inflight_refs):
            ref = await self._collector._seal_reference_body(
                self._inflight_refs[self._inflight_ref_index]
            )
            self._inflight_refs[self._inflight_ref_index] = ref
            if self._ref_was_collected(ref):
                self._inflight_ref_index += 1
                continue
            yield ref
            self._mark_ref_collected(ref)
            self._inflight_ref_index += 1

    async def _crawl_page(
        self,
        url: str,
        scope: ScopePolicy,
        depth: int,
    ) -> AsyncIterator[JSReference]:
        """Recursively crawl pages."""
        if depth > self.config.max_depth:
            return

        normalized = normalize_url(url)
        if normalized in self._visited_urls:
            return

        self._visited_urls.add(normalized)

        # A persisted ref suffix is authenticated evidence. Deliver it before any optional
        # refetch needed only to complete ref or link discovery.
        suffix_iterator = self._yield_inflight_ref_suffix()
        try:
            async for ref in suffix_iterator:
                yield ref
        finally:
            close = getattr(suffix_iterator, "aclose", None)
            if callable(close):
                result = close()
                if isawaitable(result):
                    await result

        need_page_fetch = (
            not self._inflight_refs_complete
            or (depth < self.config.max_depth and not self._inflight_links_complete)
        )
        soup: BeautifulSoup | None = None
        if need_page_fetch:
            if self._inflight_html is not None:
                soup = BeautifulSoup(self._inflight_html, "lxml")
                if not self._inflight_document_url:
                    self._inflight_document_url = normalized or url
            else:
                if not self._collector._client:
                    await self._collector.setup()
                if self._collector._client is None:
                    return

                try:
                    response = await self._collector._request(url, scope)
                    observe_response_body(self._collector._response_observer, "static", response)
                    if self._is_redirect_http_status(response.status_code):
                        self._record_terminal_failure(
                            url,
                            f"HTTP {response.status_code} redirect response was not followed",
                            "static_redirect_not_followed",
                            response.status_code,
                        )
                        return
                    response.raise_for_status()
                except UnsafeRequestTarget as e:
                    logger.warning("Blocked unsafe static crawl request %s: %s", e.url, e.reason)
                    self._record_terminal_failure(
                        e.url,
                        e.reason,
                        "static_request_policy_blocked",
                    )
                    return
                except ResponseTooLarge as e:
                    logger.warning("Static crawl response exceeded body limit for %s", e.url)
                    self._record_terminal_failure(
                        e.url,
                        "response exceeded configured decoded-body limit",
                        "static_response_too_large",
                    )
                    return
                except httpx.TooManyRedirects as exc:
                    logger.warning("Static crawl exceeded redirect limit for %s", url)
                    self._record_terminal_failure(
                        url,
                        exc.reason if isinstance(exc, RedirectPolicyError) else "redirect limit exceeded",
                        "static_redirect_limit_exceeded",
                    )
                    return
                except httpx.HTTPStatusError as e:
                    status = e.response.status_code
                    logger.debug(f"HTTP error crawling {url}: {status}")
                    if self._is_transient_http_status(status):
                        self._record_retryable_failure(url, f"HTTP {status}", status)  # DQ-C06
                        self._inflight_retryable_failure = True
                    else:
                        self._record_terminal_failure(
                            url,
                            f"HTTP {status}",
                            "static_http_terminal",
                            status,
                        )
                    return
                except httpx.RequestError as e:
                    logger.debug(f"Request error crawling {url}: {e}")
                    self._record_retryable_failure(url, f"request error: {type(e).__name__}")  # DQ-C06
                    self._inflight_retryable_failure = True
                    return

                if not _response_looks_like_html(response):
                    return

                self._inflight_document_url = _response_document_url(response, url)
                self._inflight_html, self._inflight_document_encoding = response_html_text(
                    response,
                )
                soup = BeautifulSoup(self._inflight_html, "lxml")

        document_url = self._inflight_document_url or normalized or url
        if soup is not None and not self._inflight_refs_complete:
            discovered_refs: list[JSReference] = []
            seen_page_refs: set[str] = set()
            async for ref in self._collector._collect_script_tags(
                soup, document_url, scope, document_encoding=self._inflight_document_encoding,
            ):
                ref_key = _reference_resume_identity(ref)
                if ref_key in seen_page_refs:
                    continue
                seen_page_refs.add(ref_key)
                discovered_refs.append(ref)
            async for ref in self._collector._collect_preload_links(
                soup, document_url, scope, document_encoding=self._inflight_document_encoding,
            ):
                ref_key = _reference_resume_identity(ref)
                if ref_key in seen_page_refs:
                    continue
                seen_page_refs.add(ref_key)
                discovered_refs.append(ref)
            for ref in self._collector._collect_framework_manifests(soup, document_url, scope):
                ref_key = _reference_resume_identity(ref)
                if ref_key in seen_page_refs:
                    continue
                seen_page_refs.add(ref_key)
                discovered_refs.append(ref)
            self._inflight_refs = discovered_refs
            self._inflight_ref_index = min(self._inflight_ref_index, len(self._inflight_refs))
            self._inflight_refs_complete = True
            await self._notify_page_complete()

        suffix_iterator = self._yield_inflight_ref_suffix()
        try:
            async for ref in suffix_iterator:
                yield ref
        finally:
            close = getattr(suffix_iterator, "aclose", None)
            if callable(close):
                result = close()
                if isawaitable(result):
                    await result

        # Extract page links from the same parsed HTML
        if depth < self.config.max_depth:
            links = list(self._inflight_links)
            if not self._inflight_links_complete:
                if soup is None:
                    return
                discovered_links = self._extract_page_links(soup, document_url, scope)
                links = discovered_links[:20]
                self._record_cap_event(
                    code="static_page_link_limit",
                    url=document_url,
                    discovered=len(discovered_links),
                    retained=len(links),
                    dropped=max(0, len(discovered_links) - len(links)),
                    resumable=False,
                )
                self._inflight_links = list(links)
                self._inflight_link_index = min(self._inflight_link_index, len(self._inflight_links))
                self._inflight_links_complete = True
                await self._notify_page_complete()
            for link in links[self._inflight_link_index:]:
                normalized_link = normalize_url(link)
                if not normalized_link:
                    self._inflight_link_index += 1
                    continue
                if normalized_link in self._visited_urls:
                    self._inflight_link_index += 1
                    continue
                if any(
                    normalize_url(page_url) == normalized_link
                    for page_url, _ in self._pending_pages[self._pending_page_index:]
                ):
                    self._inflight_link_index += 1
                    continue
                self._pending_pages.append((normalized_link, depth + 1))
                self._inflight_link_index += 1
            await self._notify_page_complete()

    def _extract_page_links(
        self,
        soup: BeautifulSoup,
        base_url: str,
        scope: ScopePolicy,
    ) -> list[str]:
        """Extract page links from already-parsed HTML.

        A page whose load would end the scan's session (logout, revocation, account deletion)
        is never crawled: the crawl sends the configured cookies and auth headers. Nor is a page
        on another target's host of a multi-target run (`crawler.excluded_page_hosts`); that
        target collects its own pages.
        """
        links = []
        resolution_base = _document_resolution_base(soup, base_url)

        for a in soup.find_all("a", href=True):
            href = _tag_attr_text(a.get("href"))
            full_url = normalize_url(href, resolution_base)

            if (
                scope.is_allowed(full_url)
                and not is_session_ending_target(full_url)
                and not self.config.page_host_excluded(full_url)
            ):
                # Only HTML pages
                parsed_link = urlparse(full_url)
                resource_exts = (".js", ".css", ".png", ".jpg", ".gif", ".svg", ".pdf", ".woff", ".woff2", ".ttf", ".ico")
                if not any(parsed_link.path.endswith(ext) for ext in resource_exts):
                    links.append(full_url)

        # dict.fromkeys dedups while PRESERVING document order; list(set(...)) randomized it,
        # so which pages the caller's "first N" cap kept (and thus which JS was discovered)
        # differed every run.
        return list(dict.fromkeys(links))
