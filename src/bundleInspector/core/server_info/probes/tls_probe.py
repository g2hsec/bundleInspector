"""What ends the TLS connection: one ordinary handshake, and three odd questions.

The questions are written by hand and offer TLS 1.2 at most, so that the whole answer is readable
without finishing the handshake. They follow no other fingerprinting tool.
"""

from __future__ import annotations

import asyncio
import ipaddress
import secrets
import ssl
import struct
from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import httpcore

from bundleInspector.core.server_info.probes import transport
from bundleInspector.core.server_info.probes.plan import NotApplicable
from bundleInspector.core.server_info.probes.raw_http import NO_ANSWER, reply_shape

if TYPE_CHECKING:
    from bundleInspector.core.server_info.probes.plan import OriginProbe

UNKNOWN_PROTOCOL = "x-unknown/1"
TICKET_SECONDS = 0.3  # a ticket of TLS 1.3 follows the handshake at once
PROTOCOL_VERSION_ALERT = 70
SERVER_NAME, ALPN = 0, 16
MAX_RECORD = 16384 + 256
_CIPHERS = (0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8)  # ECDHE with AEAD only
_GROUPS = (0x001D, 0x0017)  # x25519, secp256r1
_SIGNATURES = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501)


# --- writing and reading handshake messages -----------------------------------------------------


def _u8(data: bytes) -> bytes:
    return struct.pack(">B", len(data)) + data


def _u16(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + data


def _ext(kind: int, data: bytes) -> bytes:
    return struct.pack(">H", kind) + _u16(data)


def _u16s(values: Sequence[int]) -> bytes:
    return b"".join(struct.pack(">H", value) for value in values)


def client_hello(server_name: str | None, *, alpn: Sequence[bytes] = ()) -> bytes:
    """A ClientHello that offers TLS 1.2 at most: the whole ServerHello comes back in the clear."""
    extensions = []
    if server_name is not None:
        extensions.append(_ext(SERVER_NAME, _u16(b"\0" + _u16(server_name.encode("ascii")))))
    extensions += [_ext(10, _u16(_u16s(_GROUPS))), _ext(11, _u8(b"\0")), _ext(13, _u16(_u16s(_SIGNATURES)))]
    if alpn:
        extensions.append(_ext(ALPN, _u16(b"".join(_u8(name) for name in alpn))))
    extensions += [_ext(23, b""), _ext(35, b""), _ext(0xFF01, b"\0")]
    body = (b"\x03\x03" + secrets.token_bytes(32) + _u8(secrets.token_bytes(32)) + _u16(_u16s(_CIPHERS))
            + b"\1\0" + _u16(b"".join(extensions)))
    handshake = b"\1" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + _u16(handshake)


@dataclass(frozen=True)
class TlsReply:
    kind: str  # server_hello | alert | closed | not_tls | malformed
    alert: int | None = None
    version: int | None = None
    cipher: int | None = None
    extensions: tuple[int, ...] = ()  # in the order they came
    alpn: str | None = None
    session_id: int = 0  # its length


class _Short(Exception):
    pass


def _take(data: bytes, at: int, size: int) -> tuple[bytes, int]:
    if at + size > len(data):
        raise _Short
    return data[at:at + size], at + size


def parse_server_hello(message: bytes) -> TlsReply:
    try:
        version, at = _take(message, 0, 2)
        _, at = _take(message, at, 32)
        size, at = _take(message, at, 1)
        if size[0] > 32:
            return TlsReply("malformed")
        _, at = _take(message, at, size[0])
        cipher, at = _take(message, at, 2)
        _, at = _take(message, at, 1)
        order: list[int] = []
        alpn = None
        if at < len(message):
            total, at = _take(message, at, 2)
            block, _ = _take(message, at, int.from_bytes(total, "big"))
            inner = 0
            while inner < len(block) and len(order) < 32:
                head, inner = _take(block, inner, 4)
                kind, length = struct.unpack(">HH", head)
                data, inner = _take(block, inner, length)
                order.append(kind)
                if kind == ALPN and len(data) >= 4 and data[2] == len(data) - 3:
                    alpn = data[3:].decode("latin-1")
                elif kind == 43 and len(data) == 2:
                    version = data
    except _Short:
        return TlsReply("malformed")
    return TlsReply(
        "server_hello", None, int.from_bytes(version, "big"), int.from_bytes(cipher, "big"), tuple(order), alpn,
        size[0])


def parse_tls_flight(buffer: bytes, *, final: bool) -> TlsReply | None:
    """The first thing of the readable part that means something; ``None`` asks for more."""
    handshake, at = bytearray(), 0
    if not buffer:
        return TlsReply("closed") if final else None
    if buffer[0] not in (20, 21, 22, 23):
        return TlsReply("not_tls")
    while at + 5 <= len(buffer):
        kind, length = buffer[at], int.from_bytes(buffer[at + 3:at + 5], "big")
        if length > MAX_RECORD:
            return TlsReply("malformed")
        if at + 5 + length > len(buffer):
            break
        payload = buffer[at + 5:at + 5 + length]
        at += 5 + length
        if kind == 21 and length == 2:
            return TlsReply("alert", payload[1])
        if kind != 22:  # after these two, the rest may be encrypted
            return TlsReply("malformed")
        handshake += payload
        if len(handshake) >= 4:
            size = int.from_bytes(handshake[1:4], "big")
            if handshake[0] != 2 or size > 16384:
                return TlsReply("malformed")
            if len(handshake) >= 4 + size:
                return parse_server_hello(bytes(handshake[4:4 + size]))
    return TlsReply("closed") if final else None


def _hello_wait(buffer: bytes) -> float | None:
    return 0 if parse_tls_flight(buffer, final=False) else None


# --- one ordinary connection --------------------------------------------------------------------


async def greeting(probe: OriginProbe) -> bool:
    """The certificate, and what the server chooses when HTTP/2 is offered, too."""
    if probe.scheme != "https":
        raise NotApplicable
    url = probe.url(probe.random_path())
    timeout = probe.runner.config.probe_timeout_s
    async with probe.unit(url):
        try:
            stream = await transport.connect(
                probe.host, probe.port, context=transport.unverified_context("h2", "http/1.1"), timeout=timeout)
        except transport.NETWORK_ERRORS:
            return False
        try:
            connection = stream.get_extra_info("ssl_object")
            try:
                await stream.read(1, timeout=TICKET_SECONDS)
            except (httpcore.TimeoutException, httpcore.NetworkError):
                pass  # nothing was asked, so nothing has to come
            session = getattr(connection, "session", None)
            seconds = session.ticket_lifetime_hint if session is not None and session.has_ticket else None
        finally:
            await stream.aclose()
    seen = probe.bare(url)
    if seen.response is not None:
        probe.observer.add_connection(seen.response, connection)
    if seconds:
        probe.add(seen, "protocol:tls-ticket", str(seconds))
    return True


# --- three odd questions ------------------------------------------------------------------------


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


class _TooManyFailures(Exception):
    pass


async def anomalies(probe: OriginProbe) -> bool:
    if probe.scheme != "https" or probe.knows_front(("front", "edge")):
        raise NotApplicable
    questions = _Questions(probe)
    try:
        await questions.run()
    except _TooManyFailures:
        pass
    return questions.answered


class _Questions:
    def __init__(self, probe: OriginProbe) -> None:
        self.probe, self.failures, self.answered = probe, 0, False

    def _count(self, end: str) -> None:
        """Two connections in a row that came to nothing end the group."""
        self.failures = self.failures + 1 if end in NO_ANSWER else 0
        self.answered = self.answered or end not in NO_ANSWER
        if self.failures > 1:
            raise _TooManyFailures

    async def _hello(self, server_name: str | None, alpn: Sequence[bytes] = ()) -> tuple[Any, TlsReply | None]:
        probe = self.probe
        url = probe.url(probe.random_path())
        buffer, end = await probe.send_bytes(url, client_hello(server_name, alpn=alpn), _hello_wait, tls=False)
        self._count(end)
        # No answer in time proves nothing, and a connection that was never made even less.
        reply = None if not buffer and end in NO_ANSWER else parse_tls_flight(buffer, final=True)
        return probe.bare(url), reply

    async def run(self) -> None:
        probe = self.probe
        host = None if _is_address(probe.host) else probe.host
        seen, reply = await self._hello(host, (UNKNOWN_PROTOCOL.encode(),))
        modern_only = reply is not None and reply.kind == "alert" and reply.alert == PROTOCOL_VERSION_ALERT
        if reply is not None and not modern_only:
            value = _alpn_value(reply)
            if value is not None:
                probe.add(seen, "alpn_reply", value)
            self._add_hello(seen, reply)
            if value == "selected:http/1.1":
                return  # only one family of servers chooses a name nobody offered
        first = probe.runner.asks_address(probe.origin)
        if modern_only:
            await self._modern(host)
        elif host is not None and first:
            seen, reply = await self._hello(f"{probe.secret()}.invalid")
            value = None if reply is None else _name_value(reply)
            if value is not None:
                probe.add(seen, "sni_reply", value)
                self._add_hello(seen, reply)
        if first:
            await self._plain_text()

    def _add_hello(self, seen: Any, reply: TlsReply | None) -> None:
        if reply is not None and reply.kind == "server_hello":
            listed = ",".join(map(str, reply.extensions))
            self.probe.add(seen, "protocol:tls-hello", f"{listed};sid={reply.session_id}")

    async def _modern(self, host: str | None) -> None:
        """A server that refuses TLS 1.2 gets the question about the protocol once more."""
        probe = self.probe
        url = probe.url(probe.random_path())
        timeout = probe.runner.config.probe_timeout_s
        async with probe.unit(url):
            try:
                stream = await transport.connect(probe.host, probe.port, timeout=timeout)
            except transport.NETWORK_ERRORS:
                value = "connect"
            else:
                value = await alpn_question_tls13(stream, host, timeout=timeout)
        self._count("connect" if value in {"connect", "closed"} else "complete")
        if value not in {"connect", "rejected", "closed"}:
            probe.add(probe.bare(url), "alpn_reply", value)

    async def _plain_text(self) -> None:
        """Plain HTTP on the port of TLS: several servers explain in their own words what is wrong."""
        probe = self.probe
        path = probe.random_path()
        payload = transport.raw_request(probe.host_header, path, user_agent=probe.runner.user_agent)
        raw, end = await probe.send_bytes(probe.url(path), payload, transport.reply_wait, tls=False)
        self._count(end)
        reply = transport.parse_raw_reply(raw, end)
        if reply.status is None:
            return  # an alert in answer to text says no more than that TLS was expected
        seen = probe.read(probe.url(path), reply, ordinary=False)
        if not probe.has_family(seen, "parser_error_page"):
            probe.add(seen, "protocol:plain-on-tls", reply_shape(reply))


def _alpn_value(reply: TlsReply) -> str | None:
    if reply.kind == "alert":
        return f"alert:{reply.alert}"
    if reply.kind != "server_hello":
        return None
    if reply.alpn is None:
        return "none"
    return "selected:http/1.1" if reply.alpn == "http/1.1" else "selected-unoffered"


def _name_value(reply: TlsReply) -> str | None:
    if reply.kind == "alert":
        return f"alert:{reply.alert}"
    if reply.kind == "server_hello":
        return "ack" if SERVER_NAME in reply.extensions else "noack"
    return "closed" if reply.kind == "closed" else None


async def alpn_question_tls13(stream: httpcore.AsyncNetworkStream, host: str | None, *, timeout: float) -> str:
    """The question about an unknown protocol for a server that speaks TLS 1.3 only: ``alert:<n>``,
    ``selected-unoffered``, ``none``, ``rejected`` or ``closed``."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols([UNKNOWN_PROTOCOL])
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=host)
    loop = asyncio.get_running_loop()
    deadline, total = loop.time() + timeout, 0
    try:
        while True:
            try:
                tls.do_handshake()
                return "none" if tls.selected_alpn_protocol() is None else "selected-unoffered"
            except ssl.SSLWantReadError:
                pass
            except ssl.SSLError as error:
                # The server chose a name that was not offered.
                return "selected-unoffered" if error.reason == "BAD_EXTENSION" else "rejected"
            if outgoing.pending:
                await stream.write(outgoing.read(), timeout=timeout)
            left = deadline - loop.time()
            chunk = await stream.read(16384, timeout=left) if left > 0 and total < transport.RAW_CAP else b""
            if not chunk:
                return "closed"
            total += len(chunk)
            if chunk[0] == 21 and len(chunk) == 7:  # one alert in the clear
                return f"alert:{chunk[6]}"
            incoming.write(chunk)
    except (httpcore.TimeoutException, httpcore.NetworkError):
        return "closed"
    finally:
        await stream.aclose()
