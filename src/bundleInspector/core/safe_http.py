"""HTTP transport primitives that resolve a host once, at connect time, and dial that address."""

from __future__ import annotations

import asyncio
import re
import socket
import weakref
from collections.abc import Awaitable, Callable, Collection, Iterable, Mapping
from contextlib import suppress
from typing import TYPE_CHECKING, Any
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx

from bundleInspector.core.security import is_url_safe
from bundleInspector.core.text_decode import usv_text
from bundleInspector.core.web_encoding import decode_html_document, decode_web_document

if TYPE_CHECKING:
    from bundleInspector.core.collection_limits import CollectionLimitPolicy

_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
REDIRECT_CEILING = 20
_MAX_RESOLVER_WORKERS = 16
_MAX_RESOLVED_ADDRESSES = 8
_RESOLVER_SEMAPHORES: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, asyncio.Semaphore
] = weakref.WeakKeyDictionary()
# The raw `charset` parameter of a Content-Type header, for a response object without httpx's
# parsed `charset_encoding`. The label is resolved by `core.web_encoding` as a browser resolves it.
_CHARSET_PARAMETER = re.compile(r"""charset\s*=\s*["']?([^"';,\s]{1,64})""", re.IGNORECASE)


def _declared_charset(response: Any) -> str | None:
    """The raw ``charset`` label of the response's Content-Type, if any."""
    try:
        label = getattr(response, "charset_encoding", None)
    except Exception:
        label = None
    if isinstance(label, str):
        return label
    headers = getattr(response, "headers", None)
    content_type = headers.get("content-type") if headers is not None else None
    if not isinstance(content_type, str):
        return None
    match = _CHARSET_PARAMETER.search(content_type)
    return match.group(1) if match else None


def response_text(response: Any) -> str:
    """Text of a fetched page or manifest body; never raises, always Unicode scalar values.

    The server-declared ``charset`` is resolved as a browser resolves it - through the WHATWG
    Encoding Standard labels (``core.web_encoding``), never as a Python codec name: a label the
    standard does not define (``rot13``, ``utf-7``, ``cp037``, ``idna``, ...) is ignored and UTF-8
    applies, a byte order mark wins, and a defined label decodes with that encoding's decoder.
    Surrogate code points are converted by ``usv_text``.
    """
    content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)):
        text = decode_web_document(bytes(content), _declared_charset(response))
    else:
        # A response double without a byte body: only its own text exists.
        try:
            text = getattr(response, "text", "")
        except Exception:
            text = ""
    return usv_text(str(text or ""))


def response_html_text(response: Any) -> tuple[str, str]:
    """Text and encoding of a fetched HTML document, as the HTML encoding sniffing algorithm decodes it.

    A byte order mark, then the response's ``charset`` (a WHATWG label), then the prescan of the
    document's first bytes (``<meta charset>``, ``<meta http-equiv=content-type>``), then UTF-8
    (``core.web_encoding.decode_html_document``). The encoding is the WHATWG name the document was
    decoded with: its classic scripts inherit it. Never raises; Unicode scalar values only.
    """
    content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)):
        text, encoding = decode_html_document(bytes(content), _declared_charset(response))
        return usv_text(text), encoding
    return response_text(response), "UTF-8"


class UnsafeNetworkTarget(httpcore.ConnectError):
    """Raised when a connection target is refused or has no usable address."""


# What building an httpx request raises for a URL it cannot carry: InvalidURL (bad port, IDNA
# hostname httpx rejects), UnicodeError (the `idna` package's codepoint errors, a surrogate code
# point in the path), ValueError.
_UNBUILDABLE_URL_ERRORS = (httpx.InvalidURL, UnicodeError, ValueError)


def _request_or_none(
    url: str, headers: Mapping[str, str] | None = None
) -> httpx.Request | None:
    """The GET request for ``url``, or None when no HTTP request can carry it.

    That is when httpx cannot build it, or when its port is outside 0-65535: a browser's URL
    parser fails on such a port, while httpx accepts it and the attempt only fails after name
    resolution (or, where the resolver accepts the port, with a raw OverflowError on connect).
    """
    try:
        request = httpx.Request("GET", url, headers=dict(headers) if headers else None)
    except _UNBUILDABLE_URL_ERRORS:
        return None
    port = request.url.port
    if port is not None and not 0 <= port <= 65535:
        return None
    return request


def can_form_request(url: str, headers: Mapping[str, str] | None = None) -> bool:
    """True when an HTTP request can be formed for ``url`` (and ``headers``; see ``_request_or_none``)."""
    return _request_or_none(url, headers) is not None


# What a hostile host or port value raises below the transport instead of an OSError: a resolver
# that accepts a port beyond 65535 hands it to a socket that rejects it (OverflowError), an
# unencodable host (UnicodeError, a ValueError), a value of the wrong type (TypeError).
_CONNECT_VALUE_ERRORS = (ValueError, OverflowError, TypeError)


class UnsafeRequestTarget(httpx.RequestError):
    """Raised before a request when a URL or redirect hop violates request policy."""

    def __init__(self, url: str, reason: str):
        self.url = url
        self.reason = reason
        super().__init__(
            f"blocked request target: {reason}",
            request=_request_or_none(url),
        )


class ResponseTooLarge(httpx.RequestError):
    """Raised when a response exceeds its configured decoded-body budget."""

    def __init__(self, url: str, max_bytes: int):
        self.url = url
        self.max_bytes = max_bytes
        super().__init__(
            f"response body exceeds configured limit ({max_bytes} bytes)",
            request=_request_or_none(url),
        )


class RedirectPolicyError(httpx.TooManyRedirects):
    """A manual redirect chain stopped before the next request."""

    def __init__(self, reason: str, url: str):
        self.reason = reason
        super().__init__(reason, request=_request_or_none(url))


class RedirectChain:
    """Identify the actual HTTP destinations in one chain, before issuing each GET.

    Every chain stops at a repeated destination (``redirect_loop``) and beyond
    :data:`REDIRECT_CEILING` hops (``redirect_ceiling``, where a browser fails too). Only the hops
    ``hop_counts(source, target)`` counts are held to ``max_redirects`` (``redirect_limit``);
    without the callback every hop counts. ``on_uncounted_hop`` is told the target of each admitted
    hop that did not count.
    """

    def __init__(
        self,
        max_redirects: int,
        *,
        hop_counts: Callable[[str, str], bool] | None = None,
        on_uncounted_hop: Callable[[str], None] | None = None,
    ):
        self.limit = max(0, max_redirects)
        self.seen: set[tuple[bytes, bytes, int | None, bytes]] = set()
        self.counted = 0
        self._hop_counts = hop_counts
        self._on_uncounted_hop = on_uncounted_hop
        self._previous_url: str | None = None

    def admit(self, url: str) -> str | None:
        request = _request_or_none(url)
        if request is None:
            return "url_invalid"
        target = request.url
        key = (target.raw_scheme, target.raw_host, target.port, target.raw_path)
        if key in self.seen:
            return "redirect_loop"
        if len(self.seen) > REDIRECT_CEILING:
            return "redirect_ceiling"
        previous = self._previous_url
        counts = previous is not None and (
            self._hop_counts is None or self._hop_counts(previous, url)
        )
        if previous is not None and counts and self.counted + 1 > self.limit:
            return "redirect_limit"
        self.seen.add(key)
        self._previous_url = url
        if counts:
            self.counted += 1
        elif previous is not None and self._on_uncounted_hop is not None:
            self._on_uncounted_hop(url)
        return None


def normalized_origin(url: str) -> tuple[str, str, int] | None:
    """Return an exact HTTP origin with IDNA host and effective default port."""
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
        if scheme not in {"http", "https"} or not host:
            return None
        port = parsed.port or (443 if scheme == "https" else 80)
    except (TypeError, ValueError, UnicodeError):
        return None
    return scheme, host, port


def origin_bound_auth_headers(
    request_url: str,
    allowed_origins: Collection[tuple[str, str, int]],
    auth_headers: Mapping[str, str],
    cookies: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return configured credentials only for an exact normalized origin."""
    origin = normalized_origin(request_url)
    if origin is None or origin not in allowed_origins:
        return {}
    headers = {
        name: value
        for name, value in auth_headers.items()
        if name.lower() not in {"host", "content-length", "transfer-encoding", "cookie"}
    }
    if cookies:
        headers["Cookie"] = "; ".join(
            f"{name}={value}" for name, value in sorted(cookies.items())
        )
    return headers


async def get_with_safe_redirects(
    client: httpx.AsyncClient,
    url: str,
    *,
    follow_redirects: bool,
    max_redirects: int,
    is_allowed: Callable[[str], bool] | None = None,
    headers_for_url: Callable[[str], Mapping[str, str]] | None = None,
    before_request: Callable[[str], Awaitable[None]] | None = None,
    max_response_bytes: int | None = None,
    redirect_refusal: Callable[[str], str | None] | None = None,
    limits: CollectionLimitPolicy | None = None,
) -> httpx.Response:
    """GET one URL with validated manual redirect hops and per-origin credentials.

    Before each request the URL must be an ``http``/``https`` URL with a host and, when
    ``is_allowed`` is given, inside the scope; destinations are not restricted by address. The
    host is resolved once, by ``PinnedNetworkBackend`` at connect time.
    ``redirect_refusal`` judges every redirect hop (not ``url`` itself) before it is requested: a
    returned reason refuses the hop with ``UnsafeRequestTarget``.

    ``limits`` decides per URL (F-05): a hop between two unbounded URLs does not count toward
    ``max_redirects``, an unbounded URL's body may reach the storage ceiling instead of
    ``max_response_bytes``, and ``before_request`` (the request spacing) is skipped for it.
    """
    current_url = url
    redirect_count = 0
    chain = limits.redirect_chain(max_redirects) if limits is not None else RedirectChain(max_redirects)
    while True:
        failure = chain.admit(current_url)
        if failure == "url_invalid":
            raise UnsafeRequestTarget(current_url, "URL cannot form an HTTP request")
        if failure:
            raise RedirectPolicyError(failure, current_url)
        safe, reason = is_url_safe(current_url)
        if not safe:
            raise UnsafeRequestTarget(current_url, reason)
        if is_allowed is not None and not is_allowed(current_url):
            raise UnsafeRequestTarget(current_url, "URL is outside configured scope")
        if redirect_count and redirect_refusal is not None:
            refusal = redirect_refusal(current_url)
            if refusal:
                raise UnsafeRequestTarget(current_url, refusal)
        if before_request is not None:
            if limits is None or limits.paced(current_url):
                await before_request(current_url)
            else:
                limits.record_bypass("unpaced", current_url, 1)

        request_headers = dict(headers_for_url(current_url)) if headers_for_url else {}
        try:
            response = await _get_response(
                client,
                current_url,
                request_headers,
                max_response_bytes=(
                    max(max_response_bytes, limits.max_body_bytes(current_url))
                    if limits is not None
                    and max_response_bytes is not None
                    and limits.unbounded(current_url)
                    else max_response_bytes
                ),
            )
        except (httpx.InvalidURL, UnicodeError):
            if _request_or_none(current_url, request_headers) is None:
                raise  # the request itself (e.g. a configured header value) cannot be formed
            # The request was formed, so this came from the response: httpx builds the follow-up
            # request of every redirect response, even with redirects disabled
            # (`response.next_request`), and decodes its host. A target-chosen Location whose host
            # it cannot decode (an `xn--` label the `idna` package rejects) raised from inside it.
            raise UnsafeRequestTarget(
                current_url, "redirect location cannot form an HTTP request"
            ) from None
        if response.status_code not in _REDIRECT_STATUS_CODES:
            return response
        location = response.headers.get("location")
        if not follow_redirects or not location:
            return response
        try:
            next_url = urljoin(current_url, location)
        except (TypeError, ValueError):
            await response.aclose()
            raise UnsafeRequestTarget(current_url, "redirect location is malformed") from None
        await response.aclose()
        current_url = next_url
        redirect_count += 1


async def _get_response(
    client: httpx.AsyncClient,
    url: str,
    headers: Mapping[str, str],
    *,
    max_response_bytes: int | None,
) -> httpx.Response:
    """Read a final response with a decoded-byte cap when streaming is available."""
    if max_response_bytes is None:
        return await client.get(url, headers=dict(headers)) if headers else await client.get(url)

    limit = max(0, int(max_response_bytes))
    stream = getattr(client, "stream", None)
    if callable(stream):
        kwargs = {"headers": dict(headers)} if headers else {}
        async with stream("GET", url, **kwargs) as response:
            if response.status_code in _REDIRECT_STATUS_CODES:
                # Redirect bodies are deliberately left unread. A detached response preserves the
                # status and headers after the streaming context closes.
                return _response_from_decoded_body(response.status_code, response.headers, b"", url)
            declared_length = response.headers.get("content-length")
            content_encoding = response.headers.get("content-encoding", "").strip().lower()
            if declared_length is not None and content_encoding in {"", "identity"}:
                with suppress(ValueError):
                    if int(declared_length) > limit:
                        raise ResponseTooLarge(url, limit)
            body = bytearray()
            chunks = response.aiter_bytes()
            try:
                async for chunk in chunks:
                    if len(body) + len(chunk) > limit:
                        raise ResponseTooLarge(url, limit)
                    body.extend(chunk)
            finally:
                close_chunks = getattr(chunks, "aclose", None)
                if callable(close_chunks):
                    await close_chunks()
            return _response_from_decoded_body(response.status_code, response.headers, bytes(body), url)

    # Small test doubles and compatibility clients may only expose ``get``. The post-read check
    # preserves policy correctness, though production AsyncClient instances always stream above.
    response = await client.get(url, headers=dict(headers)) if headers else await client.get(url)
    content = getattr(response, "content", None)
    if content is None:
        content = str(getattr(response, "text", "") or "").encode("utf-8")
    if len(content) > limit:
        close = getattr(response, "aclose", None)
        if callable(close):
            await close()
        raise ResponseTooLarge(url, limit)
    return response


def _response_from_decoded_body(
    status: int, headers: Mapping[str, str], body: bytes, url: str,
) -> httpx.Response:
    # aiter_bytes() has already decoded Content-Encoding. Supplying the original
    # encoding to HTTPX's content constructor would decode those bytes again.
    # Populate the body first, then restore the wire headers just as a fully read
    # native HTTPX response retains encoded Content-Length/Content-Encoding.
    result = httpx.Response(status, content=body, request=httpx.Request("GET", url))
    result.headers = httpx.Headers(headers)
    return result


def _resolve_validated_addresses(host: str, port: int) -> list[str]:
    """Resolve once and return the deterministic set of addresses to dial.

    Every answer is dialable whatever its address range; only an empty host, a name that does not
    resolve and an empty answer are refused.
    """
    if not host:
        raise UnsafeNetworkTarget("connection host is empty")
    try:
        answers = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        # UnicodeError: the IDNA encoding of a target-chosen host failed before any query was
        # sent (a label over 63 characters, an empty label, a surrogate code point): unresolvable.
        raise UnsafeNetworkTarget(f"unable to resolve connection host: {host}") from exc
    addresses = sorted({str(answer[4][0]) for answer in answers})
    if not addresses:
        raise UnsafeNetworkTarget(f"connection host resolved to no addresses: {host}")
    return addresses


async def resolve_validated_addresses(
    host: str,
    port: int,
    *,
    timeout: float | None,
    max_addresses: int = _MAX_RESOLVED_ADDRESSES,
    resolver: Callable[[str, int], list[str]] | None = None,
) -> list[str]:
    """Resolve under a bounded worker budget and retain that slot until the worker exits."""
    loop = asyncio.get_running_loop()
    semaphore = _RESOLVER_SEMAPHORES.get(loop)
    if semaphore is None:
        semaphore = asyncio.Semaphore(_MAX_RESOLVER_WORKERS)
        _RESOLVER_SEMAPHORES[loop] = semaphore
    deadline = None if timeout is None else loop.time() + max(0.0, timeout)

    async def remaining() -> float | None:
        if deadline is None:
            return None
        value = deadline - loop.time()
        if value <= 0:
            raise TimeoutError(f"DNS resolution timed out for {host}")
        return value

    acquire_timeout = await remaining()
    if acquire_timeout is None:
        await semaphore.acquire()
    else:
        try:
            await asyncio.wait_for(semaphore.acquire(), timeout=acquire_timeout)
        except asyncio.TimeoutError as exc:
            # Python 3.10 exposes asyncio.TimeoutError separately from builtins.TimeoutError.
            # Normalize the public contract so PinnedNetworkBackend maps every DNS timeout.
            raise TimeoutError(f"DNS resolution timed out for {host}") from exc

    resolver_impl = resolver or _resolve_validated_addresses
    worker = asyncio.create_task(asyncio.to_thread(resolver_impl, host, port))

    def release_worker_slot(task: asyncio.Task[list[str]]) -> None:
        semaphore.release()
        if not task.cancelled():
            with suppress(BaseException):
                task.exception()

    worker.add_done_callback(release_worker_slot)
    try:
        worker_timeout = await remaining()
        if worker_timeout is None:
            addresses = await asyncio.shield(worker)
        else:
            addresses = await asyncio.wait_for(asyncio.shield(worker), timeout=worker_timeout)
    except asyncio.TimeoutError as exc:
        raise TimeoutError(f"DNS resolution timed out for {host}") from exc
    except asyncio.CancelledError:
        # ``to_thread`` cannot be cancelled safely. Shielding lets the worker finish while its
        # semaphore slot remains held, preventing timed-out DNS work from growing without bound.
        raise
    return addresses[: max(1, max_addresses)]


class PinnedNetworkBackend(httpcore.AsyncNetworkBackend):
    """Resolve a host immediately before dialing and dial exactly the resolved addresses.

    httpcore still owns TLS and passes the original origin hostname as SNI, so certificate and Host
    validation remain correct. Resolution runs under the bounded worker budget of
    ``resolve_validated_addresses``, and a value error that a hostile host or port raises below
    the transport is turned into a connect error.
    """

    def __init__(self, *, backend: Any | None = None):
        self._backend = backend or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[tuple] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        loop = asyncio.get_running_loop()
        deadline = None if timeout is None else loop.time() + max(0.0, timeout)
        try:
            addresses = await resolve_validated_addresses(host, port, timeout=timeout)
        except TimeoutError as exc:
            raise httpcore.ConnectTimeout(f"connection timed out resolving {host}") from exc
        except _CONNECT_VALUE_ERRORS as exc:
            # Raw, it would escape every caller that handles httpx request errors and end the
            # crawl phase or download; it is an unreachable host like any other.
            raise httpcore.ConnectError(f"unable to resolve connection host: {host}") from exc
        last_error: BaseException | None = None
        for address in addresses:
            try:
                remaining_timeout = (
                    None if deadline is None else max(0.0, deadline - loop.time())
                )
                if remaining_timeout == 0:
                    raise httpcore.ConnectTimeout(f"connection timed out for {host}")
                return await self._backend.connect_tcp(
                    host=address,
                    port=port,
                    timeout=remaining_timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except BaseException as exc:
                if isinstance(exc, asyncio.CancelledError):
                    raise
                last_error = exc
        if last_error is not None:
            if isinstance(last_error, TimeoutError):
                raise httpcore.ConnectTimeout(f"connection timed out for {host}") from last_error
            if isinstance(last_error, _CONNECT_VALUE_ERRORS):
                raise httpcore.ConnectError(f"connection to {host} failed") from last_error
            raise last_error
        raise UnsafeNetworkTarget(f"no resolved address could be connected: {host}")

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[tuple] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        # The BundleInspector HTTP client never enables UDS. Fail closed if a future caller does.
        raise UnsafeNetworkTarget("unix-domain sockets are disabled for remote scanning")

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


def build_pinned_transport(*, max_connections: int) -> httpx.AsyncHTTPTransport:
    """Create an HTTPX transport whose connection pool uses ``PinnedNetworkBackend``."""
    limits = httpx.Limits(
        max_connections=max(1, max_connections),
        max_keepalive_connections=max(1, max_connections),
    )
    transport = httpx.AsyncHTTPTransport(
        trust_env=False,
        retries=0,
        limits=limits,
    )
    pool = getattr(transport, "_pool", None)
    if pool is None or not hasattr(pool, "_network_backend"):
        raise RuntimeError("installed httpx/httpcore does not expose a pinnable network backend")
    pool._network_backend = PinnedNetworkBackend()
    return transport
