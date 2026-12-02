"""FIX-R4G transport backstop: the browser's SOCKS proxy refuses hosts outside the scan scope.

Playwright continues every request it cannot attribute to a page frame without calling the
context route (SharedWorker requests, AudioWorklet modules, keepalive requests of an unloading
document, ...), and WebSockets of workers never reach a route. Whatever reaches the network goes
through the validating SOCKS proxy, which now also applies the host-level part of the scope:
`ScopePolicy.is_host_allowed` - a necessary condition of `is_allowed`, so no in-scope request is
ever refused by it - is asked before any DNS lookup or dial.
"""

from __future__ import annotations

import asyncio
import itertools
from urllib.parse import urlsplit

import pytest

from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import ScopeConfig, ThirdPartyPolicy
from bundleInspector.core import safe_socks
from bundleInspector.core.safe_socks import SOCKS_PROXY_HOST, ValidatingSocksProxy

URLS = [
    "https://app.example.com/",
    "https://app.example.com/denied/x",
    "https://app.example.com/allowed/y",
    "https://api.example.com/v1/users",
    "https://example.com./",
    "https://cdn.jsdelivr.net/npm/x.js",
    "https://evil.test/collect",
    "https://tracker.evil.test/p",
    "http://192.168.233.1:18983/x",
    "http://[fd00::1]/x",
    "wss://socket.example.com/live",
    "https://APP.EXAMPLE.COM/upper",
]
CONFIGS = {
    "default": ScopeConfig(),
    "denied_domain": ScopeConfig(denied_domains=["*.evil.test", "evil.test"]),
    "denied_path": ScopeConfig(denied_paths=["/denied"]),
    "skip_cdn_no_allowlist": ScopeConfig(third_party_policy=ThirdPartyPolicy.SKIP),
    "allowlist_skip": ScopeConfig(allowed_domains=["*.example.com"], third_party_policy=ThirdPartyPolicy.SKIP),
    "allowlist_tag": ScopeConfig(allowed_domains=["*.example.com"], third_party_policy=ThirdPartyPolicy.TAG_ONLY),
    "allowlist_analyze": ScopeConfig(allowed_domains=["app.example.com"], third_party_policy=ThirdPartyPolicy.ANALYZE),
    "allowed_paths": ScopeConfig(
        allowed_domains=["app.example.com"], allowed_paths=["/allowed"], third_party_policy=ThirdPartyPolicy.SKIP
    ),
    "ip_allowlist": ScopeConfig(allowed_domains=["192.168.233.1"], third_party_policy=ThirdPartyPolicy.SKIP),
}


def _host(url: str) -> str:
    return urlsplit(url.replace("wss://", "https://")).hostname or ""


@pytest.mark.parametrize(("name", "url"), list(itertools.product(CONFIGS, URLS)))
def test_host_scope_is_a_necessary_condition_of_url_scope(name, url) -> None:
    policy = ScopePolicy(CONFIGS[name])
    if policy.is_allowed(url.replace("wss://", "https://")):
        assert policy.is_host_allowed(_host(url)) is True


@pytest.mark.parametrize(
    ("name", "host", "allowed"),
    [
        ("default", "anything.example", True),
        ("denied_domain", "evil.test", False),
        ("denied_domain", "tracker.evil.test", False),
        ("denied_domain", "app.example.com", True),
        ("denied_path", "app.example.com", True),  # paths are the route's job
        ("skip_cdn_no_allowlist", "cdn.jsdelivr.net", False),
        ("skip_cdn_no_allowlist", "app.example.com", True),
        ("allowlist_skip", "api.example.com", True),
        ("allowlist_skip", "evil.test", False),
        ("allowlist_tag", "evil.test", True),
        ("allowlist_analyze", "evil.test", True),
        ("allowed_paths", "app.example.com", True),
        ("allowed_paths", "api.example.com", False),
        ("ip_allowlist", "192.168.233.1", True),
        ("ip_allowlist", "192.168.233.2", False),
        ("allowlist_skip", "APP.EXAMPLE.COM", True),
        ("allowlist_skip", "[fd00::1]", False),
        ("default", "", False),
    ],
)
def test_host_scope_decisions(name, host, allowed) -> None:
    assert ScopePolicy(CONFIGS[name]).is_host_allowed(host) is allowed


async def _socks_connect(proxy: ValidatingSocksProxy, host: str, port: int) -> int:
    reader, writer = await asyncio.open_connection(SOCKS_PROXY_HOST, proxy.port)
    try:
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        assert await reader.readexactly(2) == b"\x05\x00"
        encoded = host.encode("ascii")
        writer.write(b"\x05\x01\x00\x03" + bytes((len(encoded),)) + encoded + port.to_bytes(2, "big"))
        await writer.drain()
        version, reply, _reserved, _atyp = await reader.readexactly(4)
        assert version == 5
        return reply
    finally:
        writer.close()
        await writer.wait_closed()


async def test_a_host_outside_the_scope_is_refused_before_any_lookup(monkeypatch) -> None:
    looked_up: list[str] = []
    asked: list[str] = []

    def resolver(host: str, port: int, allow_private_ips: bool) -> list[str]:
        looked_up.append(host)
        raise safe_socks.UnsafeNetworkTarget("stop after the lookup")

    monkeypatch.setattr(safe_socks, "_resolve_validated_addresses", resolver)
    policy = ScopePolicy(CONFIGS["denied_domain"])

    def is_host_allowed(host: str) -> bool:
        asked.append(host)
        return policy.is_host_allowed(host)

    async with ValidatingSocksProxy(allow_private_ips=True, is_host_allowed=is_host_allowed) as proxy:
        refused = await _socks_connect(proxy, "tracker.evil.test", 443)
        in_scope = await _socks_connect(proxy, "app.example.com", 443)

    assert refused == 2  # "connection not allowed by ruleset"
    assert in_scope == 2  # refused by the (stub) resolver, i.e. only after the lookup
    assert asked == ["tracker.evil.test", "app.example.com"]
    assert looked_up == ["app.example.com"]


async def test_a_failing_host_predicate_fails_closed(monkeypatch) -> None:
    looked_up: list[str] = []
    monkeypatch.setattr(
        safe_socks, "_resolve_validated_addresses",
        lambda host, port, allow_private_ips: looked_up.append(host) or [],
    )

    def broken(host: str) -> bool:
        raise RuntimeError("scope unavailable")

    async with ValidatingSocksProxy(is_host_allowed=broken) as proxy:
        reply = await _socks_connect(proxy, "app.example.com", 443)

    assert reply == 1  # general failure
    assert looked_up == []


async def test_without_a_predicate_the_proxy_behaves_as_before(monkeypatch) -> None:
    looked_up: list[str] = []

    def resolver(host: str, port: int, allow_private_ips: bool) -> list[str]:
        looked_up.append(host)
        raise safe_socks.UnsafeNetworkTarget("stop after the lookup")

    monkeypatch.setattr(safe_socks, "_resolve_validated_addresses", resolver)
    async with ValidatingSocksProxy() as proxy:
        assert proxy.url == f"socks5://{SOCKS_PROXY_HOST}:{proxy.port}"
        assert await _socks_connect(proxy, "tracker.evil.test", 443) == 2

    assert looked_up == ["tracker.evil.test"]
