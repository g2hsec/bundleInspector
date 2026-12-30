"""The two ways a probe sends something: an ordinary request, or exact bytes on a new connection.

Both connect through the address-pinning backend of the scan. Neither ever carries a cookie or a
credential, neither retries, and both read a bounded part of the answer in a bounded time.
"""

from __future__ import annotations

import asyncio
import re
import ssl
import zlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from http.cookiejar import CookieJar, DefaultCookiePolicy

import httpcore
import httpx

from bundleInspector.core.safe_http import PinnedNetworkBackend, build_pinned_transport

RAW_CAP = 64 * 1024
MAX_HEADER_ROWS = 128
FALLBACK_AGENT = "bundleInspector"
_STATUS_LINE = re.compile(rb"^(HTTP/\d\.\d) (\d{3})(?: ([^\r\n]{0,256}))?\r?\n")
_LENGTH = re.compile(rb"(?i)\r\ncontent-length:[ \t]{0,8}(\d{1,9})[ \t]{0,8}\r\n")
_CHUNKED = re.compile(rb"(?i)\r\ntransfer-encoding:[ \t]{0,8}chunked[ \t]{0,8}\r\n")
# What a hostile address or answer raises instead of a transport error.
NETWORK_ERRORS = (
    httpx.HTTPError, httpx.InvalidURL, httpx.StreamError, httpcore.NetworkError, httpcore.ProtocolError,
    httpcore.TimeoutException, asyncio.TimeoutError, OSError, ValueError,
)


@dataclass(frozen=True)
class Reply:
    """What came back. ``status`` is ``None`` when no status line did, and ``end`` says how it ended:
    ``complete``, ``eof``, ``cap``, ``reset``, ``timeout``, ``connect`` (no connection), ``refused``
    (the connection was made, but no TLS session for it) or ``untrusted`` (its certificate was not
    accepted)."""

    raw: bytes
    end: str
    status: int | None = None
    phrase: str | None = None  # "" when the status line has a blank but no text
    headers: tuple[tuple[str, str], ...] = ()  # in the order and the spelling they came in
    body: bytes = b""
    seconds: float = 0.0

    def header(self, name: str) -> str | None:
        return next((value for key, value in self.headers if key.lower() == name), None)


# --- ordinary requests --------------------------------------------------------------------------


def clean_agent(user_agent: str) -> str:
    return user_agent if re.fullmatch(r"[ -~]{1,512}", user_agent) else FALLBACK_AGENT


def build_probe_client(user_agent: str, *, connections: int) -> httpx.AsyncClient:
    """A client that keeps no cookie, follows no redirect and asks for plain English pages."""
    return httpx.AsyncClient(
        headers={"User-Agent": clean_agent(user_agent), "Accept-Language": "en", "Accept-Encoding": "identity"},
        cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=[])),
        follow_redirects=False, trust_env=False,
        transport=build_pinned_transport(max_connections=connections),
    )


def _plain(body: bytes, encoding: str, limit: int) -> bytes:
    """A body that came compressed although plain bytes were asked for."""
    if encoding in {"", "identity"}:
        return body
    if encoding not in {"gzip", "x-gzip", "deflate"}:
        return b""
    try:
        return zlib.decompressobj(47).decompress(body, limit)
    except zlib.error:
        return b""


async def _send(
    client: httpx.AsyncClient, method: str, url: str, headers: Sequence[tuple[str, str]], content: bytes | None,
    limit: int,
) -> Reply:
    async with client.stream(method, url, headers=list(headers), content=content) as response:
        body = bytearray()
        async for chunk in response.aiter_raw():
            body += chunk
            if len(body) > limit:
                break
        rows = tuple((name.decode("latin-1"), value.decode("latin-1")) for name, value in response.headers.raw)
        encoding = response.headers.get("content-encoding", "").strip().lower()
        return Reply(
            b"", "cap" if len(body) > limit else "complete", response.status_code, response.reason_phrase, rows,
            _plain(bytes(body[:limit]), encoding, limit))


def _is_untrusted(error: BaseException) -> bool:
    """Whether the certificate was the reason; the transport wraps the error of the TLS library."""
    at: BaseException | None = error
    for _ in range(8):
        if at is None or isinstance(at, ssl.SSLCertVerificationError):
            break
        at = at.__cause__ or at.__context__
    return isinstance(at, ssl.SSLCertVerificationError)


async def request(
    client: httpx.AsyncClient, method: str, url: str, headers: Sequence[tuple[str, str]], *,
    content: bytes | None = None, limit: int = RAW_CAP, timeout: float,
) -> Reply:
    """One request. A failure is an answer too: it says how the connection ended."""
    loop = asyncio.get_running_loop()
    started = loop.time()
    try:
        reply = await asyncio.wait_for(_send(client, method, url, headers, content, limit), timeout)
    except (
        httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.InvalidURL, httpx.UnsupportedProtocol,
    ) as error:
        reply = Reply(b"", "untrusted" if _is_untrusted(error) else "connect")
    except (httpx.TimeoutException, asyncio.TimeoutError):
        reply = Reply(b"", "timeout")
    except NETWORK_ERRORS:
        reply = Reply(b"", "reset")
    return Reply(**{**reply.__dict__, "seconds": loop.time() - started})


# --- exact bytes --------------------------------------------------------------------------------


def unverified_context(*protocols: str) -> ssl.SSLContext:
    """For probes that ask what answers, not whether to trust it. Nothing secret is sent."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    if protocols:
        context.set_alpn_protocols(list(protocols))
    return context


async def connect(
    address: str, port: int, *, context: ssl.SSLContext | None = None, server_name: str = "", timeout: float,
) -> httpcore.AsyncNetworkStream:
    """A new connection to one host, inside TLS when a context is given."""
    stream = await PinnedNetworkBackend().connect_tcp(address, port, timeout=timeout)
    if context is None:
        return stream
    try:
        return await stream.start_tls(context, server_hostname=server_name or address, timeout=timeout)
    except BaseException:
        await stream.aclose()
        raise


def protocol_of(stream: httpcore.AsyncNetworkStream) -> str | None:
    """What the server chose of the protocols it was offered."""
    connection = stream.get_extra_info("ssl_object")
    return connection.selected_alpn_protocol() if connection is not None else None


async def exchange(
    stream: httpcore.AsyncNetworkStream, payload: bytes, wait: Callable[[bytes], float | None], *, timeout: float,
    farewell: bytes = b"",
) -> tuple[bytes, str]:
    """Send ``payload`` once, read the answer and close the connection.

    ``wait`` looks at what was received: ``None`` reads on, 0 is the end, and a positive number is
    how many more seconds to read.
    """
    loop, buffer, end = asyncio.get_running_loop(), bytearray(), "eof"
    deadline = loop.time() + timeout
    try:
        await stream.write(payload, timeout=timeout)
        while True:
            left = deadline - loop.time()
            if left <= 0:
                end = "timeout"
                break
            chunk = await stream.read(min(16384, RAW_CAP - len(buffer)), timeout=left)
            if not chunk:
                break
            buffer += chunk
            more = wait(bytes(buffer))
            if more == 0 or len(buffer) >= RAW_CAP:
                end = "complete" if more == 0 else "cap"
                break
            if more is not None:
                deadline = min(deadline, loop.time() + more)
        if farewell and end != "eof":
            await stream.write(farewell, timeout=1.0)
    except httpcore.TimeoutException:
        end = "timeout"
    except (httpcore.NetworkError, OSError):
        end = "reset"
    finally:
        await stream.aclose()
    return bytes(buffer), end


def raw_request(
    host_header: str | None, path: str, *, method: str = "GET", version: str = "HTTP/1.1", user_agent: str,
    pad_to: int = 0,
) -> bytes:
    """The only place that writes a request by hand: line ends and headers are fixed here."""
    if not re.fullmatch(r"/[!-~]{0,511}", path):
        raise ValueError("probe path")
    if not re.fullmatch(r"[A-Z]{1,16}", method) or not re.fullmatch(r"HTTP/\d\.\d", version):
        raise ValueError("probe request line")
    if host_header is not None and not re.fullmatch(r"[0-9A-Za-z.\-_:\[\]]{1,262}", host_header):
        raise ValueError("probe host")
    if pad_to:
        path += "?p=" + "a" * (pad_to - len(path) - 3)
    lines = [f"{method} {path} {version}"]
    if host_header is not None:
        lines.append(f"Host: {host_header}")
    lines += [f"User-Agent: {clean_agent(user_agent)}", "Connection: close", "", ""]
    return "\r\n".join(lines).encode("ascii")


def dechunk(data: bytes) -> bytes:
    """Complete chunks of a chunked body."""
    out, at = bytearray(), 0
    while (cut := data.find(b"\r\n", at, at + 40)) >= 0:
        size = re.fullmatch(rb"([0-9A-Fa-f]{1,8})(?:;[ -~]{0,28})?", data[at:cut])
        if size is None or int(size[1], 16) == 0:
            break
        at = cut + 2 + int(size[1], 16)
        out += data[cut + 2:at]
        at += 2
    return bytes(out)


def reply_wait(buffer: bytes) -> float | None:
    """Whether an HTTP/1.x answer is complete."""
    cut = buffer.find(b"\r\n\r\n")
    if cut < 0:
        return None
    head, body = buffer[:cut + 2], buffer[cut + 4:]
    length = _LENGTH.search(head)
    if length is not None:
        return 0 if len(body) >= int(length[1]) else None
    return 0 if _CHUNKED.search(head) and (b"\r\n" + body).endswith(b"\r\n0\r\n\r\n") else None


def parse_raw_reply(raw: bytes, end: str) -> Reply:
    """An answer as it came. No input raises: an answer without a status line is one, too."""
    line = _STATUS_LINE.match(raw)
    if line is None:
        return Reply(raw, end, body=raw)
    head, _, body = raw.partition(b"\r\n\r\n")
    rows = [row.partition(b":") for row in head.split(b"\r\n")[1:MAX_HEADER_ROWS + 1]]
    headers = tuple(
        (name.decode("latin-1"), value.strip().decode("latin-1")[:1024])
        for name, colon, value in rows if colon and 0 < len(name) <= 128)
    if _CHUNKED.search(head + b"\r\n"):
        body = dechunk(body)
    phrase = None if line[3] is None else line[3].decode("latin-1")
    return Reply(raw, end, int(line[2]), phrase, headers, body)
