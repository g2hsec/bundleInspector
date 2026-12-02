"""FIX-RX2 item 3: one bad target value can never end the scan or be retried forever.

Before FIX-RX2:
* the static and manifest crawl phases were not contained (only headless was): an exception escaping
  either collector propagated out of `_crawl_url` and ended the crawl stage - and the scan;
* `PinnedNetworkBackend.connect_tcp` re-raised resolution/connect errors that are not OSErrors raw
  (OverflowError for a port beyond 65535 a resolver accepted, ValueError / TypeError / UnicodeError
  from a hostile host): not an httpx error, so every caller handling request errors let it escape;
* `_download_js` sent a script URL no request can carry, or followed a response whose redirect
  Location httpx cannot decode (it builds the follow-up of every redirect): idna / InvalidURL errors
  made `download_one` retry it and record it as a RETRYABLE failure that `--resume` retries forever.

Hermetic: name resolution is replaced by a failing fake, HTTP goes to `httpx.MockTransport`, and the
pinned backend's own resolver and socket backend are test doubles.
"""

from __future__ import annotations

import socket
from typing import Any

import httpcore
import httpx
import pytest

from bundleInspector.config import Config, CrawlerConfig, ThirdPartyPolicy
from bundleInspector.core import safe_http
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.safe_http import PinnedNetworkBackend, can_form_request
from bundleInspector.storage.models import JSReference

_BAD_PUNYCODE_HOST = "xn--zz-zzzzzzzzz.example.com"


@pytest.fixture(autouse=True)
def _no_name_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: Any, *_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError(f"unexpected DNS query for {host!r}")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)


class _RaisingSocketBackend:
    def __init__(self, error: BaseException) -> None:
        self.error = error
        self.calls: list[tuple[str, int]] = []

    async def connect_tcp(self, *, host: str, port: int, **_kwargs: Any) -> Any:
        self.calls.append((host, port))
        raise self.error

    async def sleep(self, seconds: float) -> None:
        return None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error",
    [ValueError("embedded value"), OverflowError("port"), TypeError("type"), UnicodeError("label")],
    ids=["value", "overflow", "type", "unicode"],
)
async def test_pinned_resolution_value_errors_are_connect_errors(
    error: Exception, monkeypatch: pytest.MonkeyPatch
) -> None:
    def resolve(*_args: Any) -> list[str]:
        raise error

    monkeypatch.setattr(safe_http, "_resolve_validated_addresses", resolve)

    with pytest.raises(httpcore.ConnectError) as caught:
        await PinnedNetworkBackend().connect_tcp("example.com", 443)

    assert caught.value.__cause__ is error


@pytest.mark.asyncio
async def test_pinned_connect_overflow_is_a_connect_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(safe_http, "_resolve_validated_addresses", lambda *_args: ["93.184.216.34"])
    socket_backend = _RaisingSocketBackend(OverflowError("connect(): port must be 0-65535."))

    with pytest.raises(httpcore.ConnectError) as caught:
        await PinnedNetworkBackend(backend=socket_backend).connect_tcp("example.com", 99999)

    assert isinstance(caught.value.__cause__, OverflowError)
    assert socket_backend.calls == [("93.184.216.34", 99999)]


@pytest.mark.asyncio
async def test_pinned_connect_keeps_transport_errors_and_other_exceptions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(safe_http, "_resolve_validated_addresses", lambda *_args: ["93.184.216.34"])
    refused = httpcore.ConnectError("refused")
    with pytest.raises(httpcore.ConnectError) as caught:
        await PinnedNetworkBackend(backend=_RaisingSocketBackend(refused)).connect_tcp(
            "example.com", 443
        )
    assert caught.value is refused

    bug = RuntimeError("not a target value")
    with pytest.raises(RuntimeError) as unrelated:
        await PinnedNetworkBackend(backend=_RaisingSocketBackend(bug)).connect_tcp(
            "example.com", 443
        )
    assert unrelated.value is bug


@pytest.mark.asyncio
async def test_pinned_transport_surfaces_an_httpx_connect_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(safe_http, "_resolve_validated_addresses", lambda *_args: ["93.184.216.34"])
    transport = safe_http.build_pinned_transport(allow_private_ips=False, max_connections=1)
    transport._pool._network_backend = PinnedNetworkBackend(
        backend=_RaisingSocketBackend(OverflowError("port"))
    )

    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(httpx.ConnectError):
            await client.get("http://example.com:99999/app.js")


def test_can_form_request_checks_headers_too() -> None:
    assert can_form_request("https://example.com/a.js", {"X-Token": "ok"}) is True
    assert can_form_request("https://example.com/a.js", {"X-Token": "caf" + chr(0xE9)}) is False
    assert can_form_request("https://example.com:99999/a.js") is False


def _download_orchestrator(handler: Any) -> Orchestrator:
    config = Config()
    config.scope.allowed_domains = ["example.com"]
    config.scope.third_party_policy = ThirdPartyPolicy.SKIP
    orchestrator = Orchestrator(config)
    orchestrator._download_client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return orchestrator


@pytest.mark.asyncio
async def test_download_skips_a_url_no_request_can_carry_without_sending() -> None:
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(200, content=b"var a = 1;", request=request)

    orchestrator = _download_orchestrator(handler)
    try:
        result = await orchestrator._download_js(JSReference(url="https://example.com:99999/app.js"))
    finally:
        await orchestrator._download_client.aclose()

    assert result is None
    assert sent == []


@pytest.mark.asyncio
async def test_download_skips_a_redirect_whose_location_no_request_can_carry() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://example.com/r.js"
        location = "https://" + _BAD_PUNYCODE_HOST + "/x.js"
        return httpx.Response(302, headers={"location": location}, request=request)

    orchestrator = _download_orchestrator(handler)
    try:
        result = await orchestrator._download_js(JSReference(url="https://example.com/r.js"))
    finally:
        await orchestrator._download_client.aclose()

    assert result is None


@pytest.mark.asyncio
async def test_download_of_an_ordinary_script_is_unchanged() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        headers = {"content-type": "application/javascript"}
        return httpx.Response(200, headers=headers, content=b"var a = 1;", request=request)

    orchestrator = _download_orchestrator(handler)
    try:
        asset = await orchestrator._download_js(JSReference(url="https://example.com/app.js"))
    finally:
        await orchestrator._download_client.aclose()

    assert asset is not None
    assert asset.content == b"var a = 1;"


class _Collector:
    error: BaseException | None = None
    yielded: str | None = None

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        pass

    async def __aenter__(self) -> _Collector:
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        return None

    async def collect(self, url: str, scope: Any):
        del scope
        if self.yielded is not None:
            yield JSReference(url=f"{url}/{self.yielded}")
        if self.error is not None:
            raise self.error


def _collector(error: BaseException | None, yielded: str | None) -> type[_Collector]:
    return type("_PhaseCollector", (_Collector,), {"error": error, "yielded": yielded})


def _crawl_orchestrator(monkeypatch: pytest.MonkeyPatch, *, static: type, manifest: type) -> Orchestrator:
    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr("bundleInspector.core.orchestrator.StaticCollector", static)
    monkeypatch.setattr("bundleInspector.core.orchestrator.ManifestCollector", manifest)
    return Orchestrator(Config(crawler=CrawlerConfig(max_depth=0, use_headless=False)))


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["static", "manifest"])
async def test_a_collector_fault_ends_only_its_phase_as_a_terminal_issue(
    phase: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    fault = ValueError("hostile target value")
    static = _collector(fault if phase == "static" else None, "static.js")
    manifest = _collector(fault if phase == "manifest" else None, "manifest.js")
    orchestrator = _crawl_orchestrator(monkeypatch, static=static, manifest=manifest)

    refs = await orchestrator._crawl_url("https://example.com")

    assert sorted(ref.url for ref in refs) == [
        "https://example.com/manifest.js",
        "https://example.com/static.js",
    ]
    issues = [issue for issue in orchestrator._completeness_issues if issue.code == f"{phase}_crawl_failed"]
    assert len(issues) == 1
    assert issues[0].retryable is False
    assert issues[0].details == {"phase": phase, "error_type": "ValueError"}
    assert "https://example.com" not in orchestrator._incomplete_crawl_phases


@pytest.mark.asyncio
async def test_an_os_level_collector_failure_stays_retryable(monkeypatch: pytest.MonkeyPatch) -> None:
    static = _collector(OSError("socket"), None)
    orchestrator = _crawl_orchestrator(monkeypatch, static=static, manifest=_collector(None, None))

    await orchestrator._crawl_url("https://example.com")

    issues = [issue for issue in orchestrator._completeness_issues if issue.code == "static_crawl_failed"]
    assert len(issues) == 1 and issues[0].retryable is True
    assert orchestrator._incomplete_crawl_phases["https://example.com"] == {"static"}


@pytest.mark.asyncio
async def test_cancellation_of_a_phase_still_propagates(monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio

    static = _collector(asyncio.CancelledError(), None)
    orchestrator = _crawl_orchestrator(monkeypatch, static=static, manifest=_collector(None, None))

    with pytest.raises(asyncio.CancelledError):
        await orchestrator._crawl_url("https://example.com")
