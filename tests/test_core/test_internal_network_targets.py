"""Remote scanning does not block destinations by IP address or host name.

Loopback, RFC 1918 / CGNAT / ULA, link-local and cloud-metadata destinations - as IP literals in
any spelling, as IPv6 forms that embed an IPv4 address, or as names such as ``localhost`` - pass
the request-URL check, the pinned transport's resolver and redirect handling like a public host.
The request-URL check judges syntax only and never resolves a name. The former private-IP opt-in
is gone from the configuration and the CLI.
"""

from __future__ import annotations

import asyncio
import socket
from typing import Any

import httpx
import pytest
from click.testing import CliRunner
from pydantic import ValidationError

from bundleInspector.cli import main
from bundleInspector.config import Config, ScopeConfig
from bundleInspector.core import safe_http
from bundleInspector.core.security import is_url_safe, sanitize_url

INTERNAL_URLS = [
    "http://localhost/admin",
    "http://LOCALHOST.localdomain:3000/",
    "http://127.0.0.1:8080/",
    "http://2130706433/",                                  # 127.0.0.1 as one decimal number
    "http://0x7f000001/",                                  # 127.0.0.1 in hexadecimal
    "http://[::1]/api",
    "http://0.0.0.0:9000/",
    "http://10.0.0.1/internal",
    "http://172.16.0.1/",
    "http://192.168.1.1/",
    "http://100.64.0.1/",
    "http://[fc00::1]/",
    "http://[fe80::1]/",
    "http://169.254.169.254/latest/meta-data/",
    "http://[fd00:ec2::254]/latest/meta-data/",
    "http://100.100.100.200/latest/meta-data/",
    "http://168.63.129.16/machine",
    "http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",       # NAT64 form of 169.254.169.254
    "http://[::ffff:127.0.0.1]/",                          # IPv4-mapped loopback
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://kubernetes.default.svc/api",
]


@pytest.fixture(autouse=True)
def _no_name_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: Any, *_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError(f"unexpected DNS query for {host!r}")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)


@pytest.mark.parametrize("url", INTERNAL_URLS)
def test_internal_destinations_pass_the_request_url_check_without_resolving(url: str) -> None:
    assert is_url_safe(url) == (True, "OK")
    assert sanitize_url(url) == url


def test_pinned_resolution_dials_internal_and_mixed_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = ["93.184.216.34", "127.0.0.1", "169.254.169.254", "10.0.0.5", "fd00:ec2::254"]

    def getaddrinfo(host: str, port: Any, *_args: Any, **_kwargs: Any) -> list[Any]:
        assert host == "internal-app.example"
        return [
            (
                socket.AF_INET6 if ":" in address else socket.AF_INET,
                socket.SOCK_STREAM,
                6,
                "",
                (address, port or 0),
            )
            for address in answers
        ]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)

    assert safe_http._resolve_validated_addresses("internal-app.example", 443) == sorted(answers)


def test_pinned_resolution_still_refuses_an_empty_host() -> None:
    with pytest.raises(safe_http.UnsafeNetworkTarget, match="connection host is empty"):
        safe_http._resolve_validated_addresses("", 443)


def test_a_redirect_to_a_metadata_address_is_followed() -> None:
    start = "https://app.example.test/start.js"
    metadata = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        if str(request.url) == start:
            return httpx.Response(302, headers={"location": metadata}, request=request)
        return httpx.Response(200, content=b"scanner-role", request=request)

    async def fetch() -> httpx.Response:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await safe_http.get_with_safe_redirects(
                client,
                start,
                follow_redirects=True,
                max_redirects=3,
                max_response_bytes=1_000_000,
            )

    response = asyncio.run(fetch())

    assert response.status_code == 200
    assert response.content == b"scanner-role"
    assert sent == [start, metadata]


def test_the_removed_private_ip_option_is_rejected_by_the_configuration() -> None:
    assert "allow_private_ips" not in ScopeConfig.model_fields
    assert "allow_private_ips" not in Config().to_dict()["scope"]
    with pytest.raises(ValidationError):
        ScopeConfig(allow_private_ips=True)
    with pytest.raises(ValidationError):
        Config.model_validate({"scope": {"allow_private_ips": False}})


def test_the_removed_private_ip_flag_is_not_a_scan_option() -> None:
    runner = CliRunner()

    help_result = runner.invoke(main, ["scan", "--help"], terminal_width=400)
    flag_result = runner.invoke(main, ["scan", "--allow-private-ips", "https://example.test/"])

    assert help_result.exit_code == 0
    assert "--allow-private-ips" not in help_result.output
    assert flag_result.exit_code == 2
    assert "No such option" in flag_result.output
