"""FIX-G S-4: IPv6 literals and DNS answers that embed a blocked IPv4 address are refused.

NAT64 / SIIT translators, 6to4 and Teredo relays, ISATAP and the deprecated IPv4-compatible
form deliver a packet sent to such an IPv6 address to the IPv4 address inside it. The SSRF
policy therefore judges the embedded IPv4 address by the IPv4 rules, for URL literals, for every
redirect hop and for resolved addresses, while an ordinary global IPv6 address stays allowed.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any

import pytest

from bundleInspector.core import safe_http, security
from bundleInspector.core.security import is_host_blocked, is_ip_blocked, is_url_safe
from bundleInspector.normalizer.sourcemap import SourceMapResolver

LOOPBACK = "127.0.0.1"
METADATA = "169.254.169.254"
PRIVATE = "192.168.1.10"


def _nat64_local_use(ipv4: str, prefix_length: int) -> str:
    """Place ``ipv4`` inside 64:ff9b:1::/48 the way RFC 6052 does for ``prefix_length``."""
    value = int(ipaddress.IPv4Address(ipv4))
    base = int(ipaddress.IPv6Address("64:ff9b:1::"))
    if prefix_length == 96:
        return str(ipaddress.IPv6Address(base | value))
    squeezed = value << (120 - prefix_length - 32)
    return str(ipaddress.IPv6Address(base | ((squeezed >> 56) << 64) | (squeezed & ((1 << 56) - 1))))


def _teredo(server: str, client: str) -> str:
    """2001::/32 with the server address and the obfuscated (bit-inverted) client address."""
    value = (0x20010000 << 96) | (int(ipaddress.IPv4Address(server)) << 64)
    value |= int(ipaddress.IPv4Address(client)) ^ 0xFFFFFFFF
    return str(ipaddress.IPv6Address(value))


def _six_to_four(ipv4: str) -> str:
    return str(ipaddress.IPv6Address((0x2002 << 112) | (int(ipaddress.IPv4Address(ipv4)) << 80) | 1))


def _isatap(prefix: str, ipv4: str, universal: bool) -> str:
    identifier = (0x02005EFE if universal else 0x00005EFE) << 32
    value = int(ipaddress.IPv6Address(prefix)) | identifier | int(ipaddress.IPv4Address(ipv4))
    return str(ipaddress.IPv6Address(value))


def _embeddings(ipv4: str) -> list[str]:
    value = int(ipaddress.IPv4Address(ipv4))
    return [
        f"64:ff9b::{ipv4}",                                         # NAT64 well-known prefix
        str(ipaddress.IPv6Address((0x64FF9B << 96) | value)),       # same, hexadecimal form
        *(_nat64_local_use(ipv4, length) for length in (48, 56, 64, 96)),
        _six_to_four(ipv4),                                         # 6to4 router address
        _teredo(ipv4, "8.8.8.8"),                                   # Teredo server
        _teredo("8.8.4.4", ipv4),                                   # Teredo client (obfuscated)
        f"::{ipv4}",                                                # IPv4-compatible
        str(ipaddress.IPv6Address(value)),                          # same, hexadecimal form
        f"::ffff:0:{ipv4}",                                         # SIIT IPv4-translated
        _isatap("2001:4860:1:2::", ipv4, universal=False),          # ISATAP identifier
        _isatap("2001:4860:1:2::", ipv4, universal=True),
    ]


@pytest.mark.parametrize("address", _embeddings(LOOPBACK) + _embeddings(METADATA) + _embeddings("0.0.0.7"))
def test_ipv6_literal_embedding_a_never_allowed_ipv4_is_blocked_even_with_the_opt_in(address: str) -> None:
    assert is_ip_blocked(address) is True
    assert is_ip_blocked(address, allow_private_ips=True) is True
    assert is_host_blocked(address, allow_private_ips=True) is True
    safe, reason = is_url_safe(f"http://[{address}]:8080/latest/meta-data/", resolve_dns=False)
    assert safe is False and reason.startswith("Blocked host")


@pytest.mark.parametrize("address", _embeddings(PRIVATE))
def test_ipv6_literal_embedding_a_private_ipv4_follows_the_private_opt_in(address: str) -> None:
    assert is_ip_blocked(address) is True
    if address.startswith("64:ff9b:1:"):
        # A local-use NAT64 address is accepted only when every placement RFC 6052 allows inside
        # the /48 decodes to an allowed IPv4 address; the zero bits of the other placements
        # decode into 0.0.0.0/8, which no opt-in opens.
        return
    assert is_ip_blocked(address, allow_private_ips=True) is False


@pytest.mark.parametrize(
    "address",
    [
        "2001:4860:4860::8888",          # ordinary global unicast
        "2606:4700:4700::1111",
        "2a00:1450:4001:82a::200e",
        "64:ff9b::8.8.8.8",              # NAT64 of a public IPv4
        _six_to_four("8.8.8.8"),         # 6to4 of a public IPv4
        _teredo("65.54.227.120", "8.8.4.4"),
        "::ffff:0:8.8.8.8",              # SIIT of a public IPv4
        "::ffff:8.8.8.8",                # IPv4-mapped public (unchanged behaviour)
        _isatap("2001:4860:1:2::", "8.8.8.8", universal=True),
        # An interface identifier that only resembles ISATAP in its last 32 bits.
        "2001:4860:1:2:1:5efe:7f00:1",
    ],
)
def test_global_ipv6_and_embeddings_of_allowed_ipv4_stay_allowed(address: str) -> None:
    assert is_ip_blocked(address) is False
    safe, reason = is_url_safe(f"https://[{address}]/app.js", resolve_dns=False)
    assert (safe, reason) == (True, "OK")


def test_already_blocked_ipv6_ranges_are_unchanged() -> None:
    for address in ("::1", "::", "fe80::1", "fc00::1", "ff02::1", f"::ffff:{LOOPBACK}"):
        assert is_ip_blocked(address) is True
    assert is_ip_blocked("fc00::1", allow_private_ips=True) is False
    assert is_ip_blocked("not-an-ip") is False


def test_resolved_answers_embedding_a_blocked_ipv4_are_refused(monkeypatch) -> None:
    answers: dict[str, list[str]] = {
        "nat64.example.test": ["64:ff9b::7f00:1"],
        "mixed.example.test": ["2606:4700:4700::1111", _six_to_four(METADATA)],
        "global.example.test": ["2606:4700:4700::1111"],
    }

    def getaddrinfo(host: str, port: Any, *_args: Any, **_kwargs: Any) -> list[Any]:
        return [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", (address, port or 0, 0, 0))
            for address in answers[host]
        ]

    monkeypatch.setattr(security.socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(safe_http.socket, "getaddrinfo", getaddrinfo)

    assert security.resolve_and_validate_host("nat64.example.test") is False
    assert security.resolve_and_validate_host("mixed.example.test") is False
    assert security.resolve_and_validate_host("global.example.test") is True
    with pytest.raises(safe_http.UnsafeNetworkTarget):
        safe_http._resolve_validated_addresses("nat64.example.test", 443, False)
    with pytest.raises(safe_http.UnsafeNetworkTarget):
        safe_http._resolve_validated_addresses("mixed.example.test", 443, True)
    assert safe_http._resolve_validated_addresses("global.example.test", 443, False) == [
        "2606:4700:4700::1111"
    ]


class _Response:
    def __init__(self, status: int, location: str | None = None, text: str = "") -> None:
        self.status_code = status
        self.headers = {"location": location} if location else {}
        self.text = text
        self.extensions: dict[str, object] = {}

    async def __aenter__(self) -> _Response:
        return self

    async def __aexit__(self, *_args: Any) -> None:
        return None

    async def aiter_bytes(self):
        yield self.text.encode()

    async def aclose(self) -> None:
        return None


class _RedirectingClient:
    def __init__(self, target: str) -> None:
        self.target = target
        self.calls: list[str] = []

    async def get(self, url: str, **_kwargs: Any) -> _Response:
        self.calls.append(url)
        return _Response(302, location=self.target)

    def stream(self, _method: str, url: str, **_kwargs: Any) -> _Response:
        self.calls.append(url)
        return _Response(302, location=self.target)


@pytest.mark.parametrize("target", [f"http://[64:ff9b::{METADATA}]/latest/meta-data/", f"http://[{_six_to_four(LOOPBACK)}]:18997/"])
async def test_redirect_hop_to_an_embedded_blocked_ipv4_is_refused_before_egress(target: str) -> None:
    start = "https://cdn.example.com/app.js.map"
    client = _RedirectingClient(target)
    resolver = SourceMapResolver()
    resolver._client = client

    assert await resolver._fetch_sourcemap(start) is None
    assert client.calls == [start]
    assert resolver.last_diagnostic.reason == "unsafe_redirect"

    download_client = _RedirectingClient(target)
    with pytest.raises(safe_http.UnsafeRequestTarget):
        await safe_http.get_with_safe_redirects(
            download_client,
            "https://cdn.example.com/app.js",
            allow_private_ips=True,
            follow_redirects=True,
            max_redirects=5,
        )
    assert download_client.calls == ["https://cdn.example.com/app.js"]
