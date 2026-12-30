"""DNS over HTTPS in its JSON form, asked of one public resolver.

The names that are looked up become known to that company. Nothing here falls back to another
resolver, and an answer never decides where the scan connects to.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

import httpx

from bundleInspector.core.server_info.probes.transport import FALLBACK_AGENT, NETWORK_ERRORS
from bundleInspector.core.text_decode import loads_json_text

if TYPE_CHECKING:
    from bundleInspector.core.server_info.probes.plan import ServerProbeCache

DOH_ENDPOINTS: dict[str, tuple[str, tuple[tuple[str, str], ...]]] = {
    "cloudflare": ("https://cloudflare-dns.com/dns-query", ()),
    # Without the last parameter Google hands a part of the client's address to the name servers.
    "google": ("https://dns.google/resolve", (("edns_client_subnet", "0.0.0.0/0"),)),
}
MAX_ANSWER_BYTES = 64 * 1024
MAX_ROWS = 256
MAX_AT_ONCE = 10
MAX_PER_SECOND = 20
MAX_LOOKUPS = 400
MAX_FAILURES = 3  # in a row; then the resolver is not there
NOERROR, SERVFAIL, NXDOMAIN = 0, 2, 3
_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}
_STRING = re.compile(r'"((?:[^"\\]|\\.){0,1024})"')
_ESCAPE = re.compile(r"\\(\d{3}|.)", re.DOTALL)


@dataclass(frozen=True)
class DnsAnswer:
    ok: bool  # nothing follows from an answer that is not
    rcode: int = -1
    hops: tuple[tuple[str, str], ...] = ()  # name, CNAME target
    values: tuple[str, ...] = ()  # of the type that was asked for
    zone: str | None = None  # owner of the SOA record in the answer or beside it

    @property
    def missing(self) -> bool:
        return self.ok and self.rcode == NXDOMAIN


NO_ANSWER = DnsAnswer(False)


def dns_name(value: object) -> str:
    return value.strip().rstrip(".").lower() if isinstance(value, str) and len(value) <= 1024 else ""


def parents(name: str) -> list[str]:
    """The names above a name, the closest first, down to two labels."""
    labels = name.split(".")
    return [".".join(labels[start:]) for start in range(1, len(labels) - 1)]


def is_under(name: str, parent: str) -> bool:
    return name == parent or name.endswith("." + parent)


def txt_value(data: str) -> str:
    """The strings of a TXT record joined; some resolvers send them without quotes."""
    if not data.startswith('"'):
        return data

    def plain(found: re.Match[str]) -> str:
        text = found[1]
        return chr(int(text)) if text.isdecimal() and len(text) == 3 and int(text) < 256 else text

    return _ESCAPE.sub(plain, "".join(_STRING.findall(data)))


def parse_doh(body: bytes, rtype: str) -> DnsAnswer:
    """The JSON form is no standard: a shape that is not known says nothing."""
    if len(body) > MAX_ANSWER_BYTES:
        return NO_ANSWER
    try:
        document = loads_json_text(body)
    except (ValueError, RecursionError):
        return NO_ANSWER
    if not isinstance(document, dict) or type(document.get("Status")) is not int:
        return NO_ANSWER
    hops, values, zone = [], [], None
    for section in ("Answer", "Authority"):
        rows: Any = document.get(section) or []
        if not isinstance(rows, list):
            return NO_ANSWER
        for row in rows[:MAX_ROWS]:
            if not isinstance(row, dict) or not isinstance(row.get("data"), str):
                return NO_ANSWER
            kind, owner, data = row.get("type"), dns_name(row.get("name")), row["data"][:4096]
            if kind == _TYPES["SOA"] and zone is None:
                zone = owner
            if section == "Authority":
                continue
            if kind == _TYPES["CNAME"] and rtype != "CNAME":
                hops.append((owner, dns_name(data)))
            elif kind == _TYPES[rtype]:
                values.append(txt_value(data) if rtype == "TXT" else data)
    return DnsAnswer(True, document["Status"], tuple(hops), tuple(values), zone)


class Resolver:
    """Every question is asked once per run. ``sent`` is told about each one that really was."""

    def __init__(self, service: str, *, timeout: float, cache: ServerProbeCache, sent: Callable[[], None]) -> None:
        self.url, self._parameters = DOH_ENDPOINTS[service]
        self.unavailable = False
        self.used = 0
        self._timeout, self._cache, self._sent = timeout, cache, sent
        self._answers: dict[tuple[str, str, int], DnsAnswer] = {}
        self._missing: set[str] = set()
        self._slots = asyncio.Semaphore(MAX_AT_ONCE)
        self._next = 0.0
        self._failures = 0
        self._client: httpx.AsyncClient

    async def __aenter__(self) -> Resolver:
        # The answers are only as good as the certificate of the resolver: this client checks it,
        # against the authorities of the system as well.
        context = httpx.create_ssl_context(trust_env=False)
        context.load_default_certs()
        self._client = httpx.AsyncClient(
            verify=context, trust_env=False, follow_redirects=False,
            headers={"Accept": "application/dns-json", "User-Agent": FALLBACK_AGENT})
        return self

    async def __aexit__(self, *error: object) -> None:
        await self._client.aclose()

    @property
    def left(self) -> int:
        return 0 if self.unavailable else MAX_LOOKUPS - self.used

    async def lookup(self, name: str, rtype: str, *, turn: int = 0) -> DnsAnswer:
        """``turn`` tells a question that is repeated on purpose from the first one."""
        name = dns_name(name)
        if not name or len(name) > 253:
            return NO_ANSWER
        if not turn and any(parent in self._missing for parent in (name, *parents(name))):
            return DnsAnswer(True, NXDOMAIN)  # nothing exists under a name that does not
        key = (name, rtype, turn)
        if key not in self._answers:
            if self.left <= 0:
                return NO_ANSWER
            answer, _ = await self._cache.run_once(("dns", self.url, *key), lambda: self._ask(name, rtype))
            self._answers[key] = answer
            if answer.missing and not answer.hops:
                self._missing.add(name)
        return self._answers[key]

    async def _ask(self, name: str, rtype: str) -> DnsAnswer:
        self.used += 1
        async with self._slots:
            loop = asyncio.get_running_loop()
            start = max(self._next, loop.time())
            self._next = start + 1 / MAX_PER_SECOND
            await asyncio.sleep(max(0.0, start - loop.time()))
            if self.unavailable:
                return NO_ANSWER
            self._sent()
            answer = await self._fetch(name, rtype)
            self._failures = 0 if answer.ok else self._failures + 1
            self.unavailable = self.unavailable or self._failures >= MAX_FAILURES
            return answer

    async def _fetch(self, name: str, rtype: str) -> DnsAnswer:
        parameters = {"name": name, "type": rtype, **dict(self._parameters)}

        async def receive() -> DnsAnswer:
            async with self._client.stream("GET", self.url, params=parameters, timeout=self._timeout) as response:
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body += chunk
                    if len(body) > MAX_ANSWER_BYTES:
                        return NO_ANSWER
                return parse_doh(bytes(body), rtype) if response.status_code == 200 else NO_ANSWER

        try:
            return await asyncio.wait_for(receive(), self._timeout)
        except NETWORK_ERRORS:
            return NO_ANSWER
