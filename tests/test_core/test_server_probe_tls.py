"""HTTP/2 greetings and the odd questions about TLS: exact bytes, every answer, and no connection too many."""

from __future__ import annotations

import random
import ssl
import struct
from typing import Any

import pytest

from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import ScopeConfig
from bundleInspector.core.server_info.certificates import read_certificate
from bundleInspector.core.server_info.facts import ServerFact
from bundleInspector.core.server_info.probes import tls_probe
from bundleInspector.core.server_info.probes.http2 import (
    H2_CLOSE,
    H2_OPEN,
    MAX_FRAME,
    h2_frame,
    h2_wait,
    parse_h2,
)
from bundleInspector.core.server_info.probes.tls_probe import (
    TlsReply,
    client_hello,
    parse_server_hello,
    parse_tls_flight,
)
from tests.fixtures.probe_server import (
    Asked,
    FakeServer,
    Lab,
    make_certificate,
    no_waiting,
    products,
    reply,
    server_context,
)

CERTIFICATE = make_certificate(("localhost", "www.localhost"))


@pytest.fixture(autouse=True)
def _fast(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)


def settings(*pairs: tuple[int, int]) -> bytes:
    return h2_frame(4, 0, b"".join(struct.pack(">HI", *pair) for pair in pairs))


NGINX_H2 = settings((3, 128), (4, 65536), (5, 16777215)) + h2_frame(8, 0, (2147418112).to_bytes(4, "big"))


# --- HTTP/2 ---------------------------------------------------------------------------------------


def test_the_first_frames_of_a_server() -> None:
    found = parse_h2(NGINX_H2)
    assert found.text() == "3=128,4=65536,5=16777215;wu=2147418112" and h2_wait(NGINX_H2) == 0
    for cut in range(len(NGINX_H2)):  # in pieces, as a network delivers it
        part = parse_h2(NGINX_H2[:cut])
        assert part.error is None and (part.settings is None) == (cut < 9 + 18)
        assert h2_wait(NGINX_H2[:cut]) in (None, 0.5)


@pytest.mark.parametrize("raw, error, text", [
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", "frame-size", ""),
    ((MAX_FRAME + 1).to_bytes(3, "big") + b"\4\0" + bytes(4), "frame-size", ""),
    (h2_frame(8, 0, bytes(4)), "not-http2", ""), (h2_frame(4, 1), "not-http2", ""), (h2_frame(4, 0, b"12345"), "not-http2", ""),
    (h2_frame(7, 0, bytes(8)), "not-http2", ""), (settings(), None, ""), (b"", None, ""),
    (settings((3, 100)) + h2_frame(7, 0, bytes(4) + (11).to_bytes(4, "big")), None, "3=100"),
    (settings((1, 2)) + b"\0\0\4\x08\0" + (5).to_bytes(4, "big") + bytes(4), None, "1=2"),  # the window of one stream
])
def test_what_is_no_greeting(raw: bytes, error: str | None, text: str) -> None:
    found = parse_h2(raw)
    assert (found.error, found.text()) == (error, text)


def test_no_frames_break_the_reader() -> None:
    chance = random.Random(3)
    for _ in range(3000):
        broken = bytearray(NGINX_H2[:chance.randrange(len(NGINX_H2) + 1)])
        for _ in range(chance.randrange(4)):
            if broken:
                broken[chance.randrange(len(broken))] = chance.randrange(256)
        parse_h2(bytes(broken)).text()
        parse_tls_flight(bytes(broken), final=chance.random() < 0.5)


async def test_the_greeting_is_answered_politely() -> None:
    received: list[bytes] = []

    def answer(asked: Asked) -> bytes:
        received.append(asked.raw)
        return NGINX_H2

    class Frames(FakeServer):
        async def _read(self, reader: Any) -> bytes:
            return await reader.read(65536)

    async with Frames(answer, context=server_context(CERTIFICATE, "h2", "http/1.1")) as server:
        lab = Lab(["h2"])
        await lab.collect(f"{server.origin}/")
        report = await lab.run()
        assert received[0] == H2_OPEN and b"".join(received[1:]) in (b"", H2_CLOSE)
        assert lab.probe_values(server.origin) == {"h2_settings": "3=128,4=65536,5=16777215;wu=2147418112"}
        assert products(report.hosts[0]) == {("front", "nginx"): "low"}
        assert lab.rows(server.origin) == {"h2": (1, "completed", None)}


async def test_a_server_without_http2_is_not_greeted() -> None:
    async with FakeServer(lambda asked: reply(), context=server_context(CERTIFICATE, "http/1.1")) as server:
        lab = Lab(["tls", "h2"])
        await lab.collect(f"{server.origin}/")
        await lab.run()
        assert lab.rows(server.origin) == {"tls": (1, "completed", None), "h2": (0, "skipped", None)}
        assert server.connections == 1 and not server.asked


# --- an ordinary handshake ------------------------------------------------------------------------


async def test_the_certificate_and_the_choice_of_protocol() -> None:
    async with FakeServer(lambda asked: reply(), context=server_context(CERTIFICATE, "h2", "http/1.1")) as server:
        lab = Lab(["tls"])
        await lab.collect(f"{server.origin}/")
        host = (await lab.run()).hosts[0]
        assert host.tls is not None
        assert (host.tls.alpn, host.tls.issuer, host.tls.san_sample) == ("h2", "Lab CA", ["localhost", "www.localhost"])
        assert host.http_versions == ["HTTP/1.1", "HTTP/2"] and not server.asked


async def test_plain_http_has_no_tls_to_ask() -> None:
    async with FakeServer(lambda asked: reply()) as server:
        lab = Lab(["tls", "h2", "tls_anomaly"])
        await lab.collect(f"{server.origin}/")
        await lab.run()
        assert not server.connections and {row[1] for row in lab.rows(server.origin).values()} == {"skipped"}


# --- odd questions --------------------------------------------------------------------------------


def server_hello(*extensions: tuple[int, bytes], session: int = 32, version: int = 0x0303) -> bytes:
    block = b"".join(struct.pack(">HH", kind, len(data)) + data for kind, data in extensions)
    body = struct.pack(">H", version) + bytes(32) + bytes((session,)) + bytes(session) + b"\xc0\x2f\0"
    if extensions:
        body += struct.pack(">H", len(block)) + block
    message = b"\2" + len(body).to_bytes(3, "big") + body
    return b"\x16\3\3" + struct.pack(">H", len(message)) + message


def alert(number: int) -> bytes:
    return b"\x15\3\3\0\2\2" + bytes((number,))


HTTP11 = b"\0\x09\x08http/1.1"


@pytest.mark.parametrize("raw, found", [
    (server_hello((23, b""), (35, b""), (0xFF01, b"\0")), TlsReply("server_hello", None, 0x0303, 0xC02F, (23, 35, 65281), None, 32)),
    (server_hello((16, HTTP11), session=0), TlsReply("server_hello", None, 0x0303, 0xC02F, (16,), "http/1.1", 0)),
    (server_hello(), TlsReply("server_hello", None, 0x0303, 0xC02F, (), None, 32)),
    (server_hello((43, b"\3\4"), (51, b"")), TlsReply("server_hello", None, 0x0304, 0xC02F, (43, 51), None, 32)),
    (alert(120), TlsReply("alert", 120)), (b"", TlsReply("closed")), (b"HTTP/1.1 400 Bad\r\n", TlsReply("not_tls")),
    (alert(112)[:6], TlsReply("closed")), (b"\x16\3\3\xff\xff", TlsReply("malformed")),
    (b"\x17\3\3\0\1x", TlsReply("malformed")), (b"\x16\3\3\0\4\1\0\0\0", TlsReply("malformed")),
    (b"\x16\3\3\0\4\2\xff\xff\xff", TlsReply("malformed")),
])
def test_the_first_flight_of_a_server(raw: bytes, found: TlsReply) -> None:
    assert parse_tls_flight(raw, final=True) == found


def test_a_hello_in_two_records_and_in_pieces() -> None:
    whole = server_hello((0, b""), (16, HTTP11))
    message = whole[5:]
    split = b"\x16\3\3\0\x14" + message[:20] + b"\x16\3\3" + struct.pack(">H", len(message) - 20) + message[20:]
    assert parse_tls_flight(split, final=False) == parse_tls_flight(whole, final=False)
    assert all(parse_tls_flight(whole[:cut], final=False) is None for cut in range(1, len(whole)))
    for cut in range(len(message) - 4):
        assert parse_server_hello(message[4:4 + cut]).kind in {"malformed", "server_hello"}


def test_the_hello_is_well_formed() -> None:
    """A real TLS library reads it and answers it."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    names: list[str | None] = []
    context = server_context(CERTIFICATE)
    context.sni_callback = lambda connection, name, _: names.append(name)
    server = context.wrap_bio(incoming, outgoing, server_side=True)
    incoming.write(client_hello("app.example.com", alpn=(b"x-unknown/1",)))
    with pytest.raises(ssl.SSLWantReadError):
        server.do_handshake()
    found = parse_tls_flight(outgoing.read(), final=False)
    assert names == ["app.example.com"] and found is not None and (found.kind, found.version) == ("server_hello", 0x0303)
    assert b"example" not in client_hello(None) and client_hello(None) != client_hello(None)


class ByHand(FakeServer):
    """Speaks TLS as far as the first flight; text gets the answer for text."""

    def __init__(self, unknown_protocol: bytes | None, unknown_name: bytes | None, text: bytes | None = None) -> None:
        self.kinds: list[str] = []

        def answer(asked: Asked) -> bytes | None:
            if asked.raw[:1] != b"\x16":
                self.kinds.append("text")
                return text
            self.kinds.append("protocol" if b"x-unknown/1" in asked.raw else "name")
            return unknown_protocol if self.kinds[-1] == "protocol" else unknown_name

        super().__init__(answer, by_hand=True)


HELLO_ACK = server_hello((0xFF01, b"\0"), (0, b""), (11, b"\1\0"), (35, b""), (23, b""), session=0)
PLAIN_NGINX = reply(400, (
    "<html>\r\n<head><title>400 The plain HTTP request was sent to HTTPS port</title></head>\r\n<body>\r\n<center><h1>400 Bad "
    "Request</h1></center>\r\n<center>The plain HTTP request was sent to HTTPS port</center>\r\n<hr><center>nginx</center>\r\n"
    "</body>\r\n</html>\r\n"), phrase="Bad Request")


@pytest.mark.parametrize("answers, kinds, values, product", [
    ((alert(120), HELLO_ACK, PLAIN_NGINX), ["protocol", "name", "text"], {
        "alpn_reply": "alert:120", "sni_reply": "ack", "protocol:tls-hello": "65281,0,11,35,23;sid=0"}, ("front", "nginx")),
    ((server_hello((16, HTTP11)), HELLO_ACK), ["protocol"], {
        "alpn_reply": "selected:http/1.1", "protocol:tls-hello": "16;sid=32"}, ("front", "apache-httpd")),
    ((alert(120), alert(112), alert(10)), ["protocol", "name", "text"], {
        "alpn_reply": "alert:120", "sni_reply": "alert:112"}, None),  # nginx and Traefik do the same
    ((server_hello(), None, None), ["protocol", "name", "text"], {
        "alpn_reply": "none", "sni_reply": "closed", "protocol:tls-hello": ";sid=32"}, None),
], ids=["nginx", "apache", "rejecting", "closing"])
async def test_three_questions(
    answers: tuple[bytes | None, ...], kinds: list[str], values: dict[str, str], product: tuple[str, str] | None,
) -> None:
    async with ByHand(*answers) as server:
        lab = Lab(["tls_anomaly"])
        await lab.collect(f"{server.origin}/")
        report = await lab.run()
        assert server.kinds == kinds and lab.probe_values(server.origin) == values
        assert lab.rows(server.origin) == {"tls_anomaly": (len(kinds), "completed", None)}
        assert product is None or product in products(report.hosts[0])


async def test_two_silent_connections_end_the_questions() -> None:
    async def never(asked: Asked) -> bytes | None:
        import asyncio

        await asyncio.get_running_loop().create_future()
        return None

    async with FakeServer(never, by_hand=True) as server:
        lab = Lab(["tls_anomaly"], changes={"probe_timeout_s": 0.2})
        await lab.collect(f"{server.origin}/")
        await lab.run()
        assert lab.rows(server.origin) == {"tls_anomaly": (2, "failed", None)} and not lab.probe_values(server.origin)


async def test_a_server_of_tls_1_3_alone_gets_three_connections_at_most() -> None:
    context = server_context(CERTIFICATE, "h2", "http/1.1", minimum=ssl.TLSVersion.TLSv1_3)

    def answer(asked: Asked) -> bytes | None:
        if b"\x03\x04" not in asked.raw[43:]:  # only TLS 1.2 was offered
            return alert(70)
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        connection = context.wrap_bio(incoming, outgoing, server_side=True)
        incoming.write(asked.raw)
        with pytest.raises(ssl.SSLWantReadError):
            connection.do_handshake()
        return outgoing.read()

    async with FakeServer(answer, by_hand=True) as server:
        lab = Lab(["tls_anomaly"])
        await lab.collect(f"{server.origin}/")
        await lab.run()
        # The TLS library of Python goes on without a protocol when it knows none of the offered ones.
        assert lab.probe_values(server.origin) == {"alpn_reply": "none"}
        assert lab.rows(server.origin) == {"tls_anomaly": (3, "completed", None)} and server.connections == 3


async def test_a_device_in_the_middle_does_not_speak_for_the_server() -> None:
    """Two sites that have nothing to do with each other show certificates of one private authority."""
    lab = Lab([])
    lab.scope = ScopePolicy(ScopeConfig(allowed_domains=["*.example.org", "*.example.net"]))
    for name in ("www.example.org", "www.example.net"):
        origin = f"https://{name}:443"
        await lab.collect(f"https://{name}/")
        _, summary = read_certificate(make_certificate((name,), "Office Gateway").der)
        lab.state.facts.add_tls(origin, {
            **summary, "verified": False, "version": "TLSv1.3", "cipher": "x", "alpn": "http/1.1"})
        for lane, field, value, signature in (
            ("probe_tls_anomaly", "alpn_reply", "selected:http/1.1", "tls.alpn.apache"),
            ("probe_h2", "h2_settings", "3=100;wu=2147418112", "http.h2.apache"),
            ("probe_range", "byterange", "<digits20>", "http.boundary.nginx"),
        ):
            lab.state.facts.add(ServerFact(
                origin=origin, kind="probe", field=field, value=value, lanes={lane}, signatures=(signature,)))
    for host in lab.report().hosts:
        assert "tls_interception_suspected" in host.notes
        assert {product for _, product in products(host)} == {"nginx"}  # what the content shows still counts


def test_the_questions_have_names() -> None:
    assert tls_probe._name_value(TlsReply("not_tls")) is None and tls_probe._alpn_value(TlsReply("closed")) is None
    assert tls_probe._name_value(TlsReply("server_hello")) == "noack"
    assert tls_probe._alpn_value(TlsReply("server_hello", alpn="h2")) == "selected-unoffered"
