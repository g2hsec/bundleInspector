"""A loopback server that records the exact bytes it received and answers with exact bytes."""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import ssl
import tempfile
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import ScopeConfig, ServerInfoConfig
from bundleInspector.core.rate_limiter import AdaptiveRateLimiter
from bundleInspector.core.server_info.observer import (
    ServerInfoObserver,
    observe_response_body,
    response_hooks,
)
from bundleInspector.core.server_info.probes import plan
from bundleInspector.core.server_info.probes.plan import ProbeRunner, ServerProbeCache
from bundleInspector.core.server_info.report import build_server_info
from bundleInspector.core.server_info.state import ServerInfoState
from bundleInspector.storage.models import ServerHost, ServerInfoReport

DATE = "Fri, 05 Jul 2024 10:00:00 GMT"


@dataclass(frozen=True)
class Asked:
    """One request as it arrived."""

    raw: bytes
    connection: int
    moment: float

    @property
    def line(self) -> str:
        return self.raw.split(b"\r\n", 1)[0].decode("latin-1")

    @property
    def method(self) -> str:
        return self.line.split(" ")[0]

    @property
    def target(self) -> str:
        return self.line.split(" ")[1] if " " in self.line else ""

    @property
    def path(self) -> str:
        return self.target.split("?")[0]

    @property
    def headers(self) -> dict[str, str]:
        rows = self.raw.partition(b"\r\n\r\n")[0].decode("latin-1").split("\r\n")[1:]
        return {name.lower(): value.strip() for name, _, value in (row.partition(":") for row in rows)}

    @property
    def body(self) -> bytes:
        return self.raw.partition(b"\r\n\r\n")[2]


def reply(
    status: int = 200, body: bytes | str = b"", headers: Iterable[tuple[str, str]] = (), *, phrase: str = "OK",
    kind: str = "text/html",
) -> bytes:
    """An answer of a server that says nothing about itself."""
    data = body.encode() if isinstance(body, str) else body
    rows = [("Date", DATE), *([("Content-Type", kind)] if kind else []), ("Content-Length", str(len(data))), *headers]
    return f"HTTP/1.1 {status} {phrase}\r\n".encode() + "".join(
        f"{name}: {value}\r\n" for name, value in rows).encode("latin-1") + b"\r\n" + data


Answer = Callable[[Asked], "bytes | None | Awaitable[bytes | None]"]


class FakeServer:
    """``answer`` returns the bytes to send back; ``None`` closes the connection without a word."""

    def __init__(self, answer: Answer, *, context: ssl.SSLContext | None = None, by_hand: bool = False) -> None:
        self._answer, self._context, self._by_hand = answer, context, by_hand
        self.asked: list[Asked] = []
        self.connections = 0
        self.port = 0
        self._server: asyncio.Server

    @property
    def origin(self) -> str:
        return f"{'https' if self._context is not None or self._by_hand else 'http'}://localhost:{self.port}"

    @property
    def lines(self) -> list[str]:
        return [item.line for item in self.asked]

    async def __aenter__(self) -> FakeServer:
        self._server = await asyncio.start_server(self._serve, "127.0.0.1", 0, ssl=self._context)
        self.port = self._server.sockets[0].getsockname()[1]
        return self

    async def __aexit__(self, *error: object) -> None:
        self._server.close()

    async def _read(self, reader: asyncio.StreamReader) -> bytes:
        if self._by_hand:  # no HTTP: whatever the first packet holds
            return await reader.read(65536)
        head = await reader.readuntil(b"\r\n\r\n")
        length = next((int(row.split(b":")[1]) for row in head.lower().split(b"\r\n") if row.startswith(b"content-length:")), 0)
        return head + (await reader.readexactly(length) if length else b"")

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections += 1
        number = self.connections
        try:
            while True:
                raw = await self._read(reader)
                if not raw:
                    break
                asked = Asked(raw, number, asyncio.get_running_loop().time())
                self.asked.append(asked)
                answer = self._answer(asked)
                data = answer if isinstance(answer, bytes) or answer is None else await answer
                if data is None:
                    break
                writer.write(data)
                await writer.drain()
                if self._by_hand or b"\r\nConnection: close\r\n" in raw or b"\r\nConnection: close\r\n" in data:
                    break
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, ssl.SSLError):
            pass
        finally:
            writer.close()


# --- certificates ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Certificate:
    der: bytes
    pem: bytes


def make_certificate(names: Sequence[str] = ("localhost",), issuer: str = "Lab CA", **unit: str) -> Certificate:
    """Self-made, for one test run; the repository holds no key."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    signer = [x509.NameAttribute(NameOID.COMMON_NAME, issuer)]
    if "organizational_unit" in unit:
        signer.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, unit["organizational_unit"]))
    if "organization" in unit:
        signer.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, unit["organization"]))
    start = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
        .issuer_name(x509.Name(signer)).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=900))
        .add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.ip_address(name)) if name[0].isdigit() else x509.DNSName(name) for name in names]), False)
        .sign(key, hashes.SHA256()))
    return Certificate(
        certificate.public_bytes(serialization.Encoding.DER),
        certificate.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def server_context(certificate: Certificate, *protocols: str, minimum: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "pair"
        path.write_bytes(certificate.pem)
        context.load_cert_chain(path)
    if protocols:
        context.set_alpn_protocols(list(protocols))
    if minimum is not None:
        context.minimum_version = minimum
    return context


# --- a scan that has already collected ------------------------------------------------------------


@dataclass
class Lab:
    """The state a scan leaves behind when the probes begin, and the runner on top of it."""

    groups: Sequence[str]
    scope: ScopePolicy = field(default_factory=lambda: ScopePolicy(ScopeConfig(allowed_domains=["localhost"])))
    changes: Mapping[str, Any] = field(default_factory=dict)
    saves: int = 0

    def __post_init__(self) -> None:
        self.state = ServerInfoState(ServerInfoConfig(probes=list(self.groups), **{"probe_timeout_s": 3.0, **self.changes}))
        self.observer = ServerInfoObserver(self.state, lambda: self.scope)
        self.limiter = AdaptiveRateLimiter(base_interval=0.0, max_concurrent=8, per_domain=True)
        self.cache = ServerProbeCache()
        self.requests: set[tuple[str, str]] = set()
        self.on_save: Callable[[], None] = lambda: None

    async def collect(
        self, url: str, status: int = 200, headers: Iterable[tuple[str, str]] = (("Content-Type", "text/html"),),
        body: bytes | str = b"", *, lane: str = "static", phrase: str = "OK",
    ) -> None:
        """An answer the scan got before the probes began. Nothing is sent for it."""
        extensions: dict[str, Any] = {"http_version": b"HTTP/1.1", "reason_phrase": phrase.encode()}
        rows = [(name.encode("latin-1"), value.encode("latin-1")) for name, value in headers]

        def answer(request: httpx.Request) -> httpx.Response:
            return httpx.Response(status, headers=rows, content=body, extensions=extensions)

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(answer), **response_hooks(self.observer, lane),
        ) as client:
            observe_response_body(self.observer, lane, await client.get(url))

    def connected(self, url: str, address: str) -> None:
        """The address a response of the scan came from."""
        response = self.observer._response("static", url, 200, ())
        assert response is not None
        self.observer._add_address(response, address)

    def runner(self, **changes: Any) -> ProbeRunner:
        async def save() -> None:
            self.saves += 1
            self.on_save()

        return ProbeRunner(self.state, **{  # type: ignore[arg-type]
            "scope": lambda: self.scope, "limiter": lambda: self.limiter, "user_agent": "Mozilla/5.0 (probe test)",
            "cache": self.cache, "save": save, "requests": self.requests, **changes})

    async def run(self, **changes: Any) -> ServerInfoReport:
        await self.runner(**changes).run()
        return self.report()

    def report(self) -> ServerInfoReport:
        report = build_server_info(self.state)
        assert report is not None
        return report

    def rows(self, origin: str) -> dict[str, tuple[int, str, str | None]]:
        return {name: (row["requests"], row["outcome"], row["reason_code"]) for name, row in self.state.probed[origin].items()}

    def probe_values(self, origin: str) -> dict[str, str]:
        return {fact.field: fact.value for fact in self.state.facts.hosts[origin].facts.values() if fact.kind == "probe"}


def products(host: ServerHost) -> dict[tuple[str, str], str]:
    return {(product.layer, product.product_id): product.level for product in host.products}


def no_waiting(monkeypatch: Any) -> list[float]:
    """Probe pauses that take no time; returns how long each would have been."""
    pauses: list[float] = []
    real = asyncio.sleep

    async def sleep(seconds: float, result: Any = None) -> Any:
        pauses.append(seconds)
        return await real(0, result)

    monkeypatch.setattr(plan.asyncio, "sleep", sleep)
    return pauses
