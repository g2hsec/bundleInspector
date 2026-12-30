"""Server information of the browser lane: wiring with doubles, and whole scans with real Chromium."""

from __future__ import annotations

import asyncio
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from bundleInspector.collector import headless as headless_module
from bundleInspector.collector.headless import HeadlessCollector, HeadlessMultiPageCollector
from bundleInspector.config import AuthConfig, Config, CrawlerConfig, ServerInfoConfig
from bundleInspector.core.orchestrator import BundleInspector
from bundleInspector.core.server_info.report import build_server_info
from bundleInspector.core.server_info.runtime_signals import RUNTIME_SIGNALS_SCRIPT
from bundleInspector.storage.models import Report
from tests.fixtures.server_info import (
    SITE,
    TOMCAT_404,
    SiteServer,
    new_state,
    observer_for,
    products,
)
from tests.test_collector.test_fixr4g_real_chromium import _chromium_installed
from tests.test_collector.test_headless import _FakeSocksProxy


class _Request:
    def __init__(self, resource_type: str) -> None:
        self.resource_type = resource_type
        self.method = "GET"


class _Response:
    """A browser response: names in lower case, repeated headers joined, details asked for apart."""

    def __init__(self, url: str, status: int, headers: list[tuple[str, str]], body: str = "", kind: str = "document") -> None:
        self.url, self.status, self.request = url, status, _Request(kind)
        self._lines, self._body = headers, body
        self.headers = {name.lower(): value for name, value in headers}
        self.asked: list[str] = []
        self.wait: asyncio.Event | None = None

    async def headers_array(self) -> list[dict[str, str]]:
        self.asked.append("headers")
        if self.wait is not None:
            await self.wait.wait()
        return [{"name": name, "value": value} for name, value in self._lines]

    async def security_details(self) -> dict[str, Any] | None:
        self.asked.append("security")
        return {"protocol": "TLS 1.3", "subjectName": "app.example.com", "issuer": "Example CA"}

    async def body(self) -> bytes:
        self.asked.append("body")
        return self._body.encode()


class _Page:
    url = f"{SITE}/start?token=1"

    def __init__(self, answer: Any) -> None:
        self.answer = answer
        self.scripts: list[str] = []

    async def evaluate(self, script: str) -> Any:
        self.scripts.append(script)
        if isinstance(self.answer, Exception):
            raise self.answer
        if self.answer is asyncio.Event:
            await asyncio.Event().wait()
        return self.answer


def _collector(state: Any) -> HeadlessCollector:
    collector = HeadlessCollector(CrawlerConfig(), AuthConfig())
    collector.bind_response_observer(observer_for(state))
    return collector


@pytest.mark.asyncio
async def test_responses_cookies_certificate_and_address() -> None:
    state = new_state()
    collector = _collector(state)
    assert collector._response_observer is not None
    collector._response_observer.observe_peer("APP.example.com", 443, "192.0.2.10")
    response = _Response(f"{SITE}/x", 404, [
        ("Content-Type", "text/html;charset=utf-8"),
        ("Set-Cookie", "JSESSIONID=1; Path=/"), ("Set-Cookie", "PHPSESSID=2")], TOMCAT_404)
    collector._observe_response(response)
    await collector._finish_observations(None)
    assert response.asked == ["headers", "security", "body"] and not collector._observation_tasks
    report = build_server_info(state)
    assert report is not None and not state.incomplete
    (host,) = report.hosts
    assert [address.ip for address in host.addresses] == ["192.0.2.10"]
    assert host.tls is not None and (host.tls.subject, host.tls.issuer) == ("app.example.com", "Example CA")
    found = products(report)
    assert found["origin/tomcat"].version.text == "9.0.80" and "app/php" in found
    assert {lane for entry in host.evidence for lane in entry.lanes} == {"headless"}


@pytest.mark.asyncio
async def test_details_are_read_once_per_host_and_for_every_document() -> None:
    collector = _collector(new_state())
    script, second = (_Response(f"{SITE}/{name}.js", 200, [("Server", "nginx")], kind="script") for name in "ab")
    pages = [_Response(f"{SITE}/{name}", 200, [("Server", "nginx")]) for name in "cd"]
    for response in (script, second, *pages):
        collector._observe_response(response)
    await collector._finish_observations(None)
    assert [bool(response.asked) for response in (script, second, *pages)] == [True, False, True, True]
    assert "body" not in script.asked + pages[0].asked, "only an error page is read"


@pytest.mark.asyncio
async def test_a_page_that_never_answers_costs_two_seconds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(headless_module, "_OBSERVATION_DRAIN_S", 0.05)
    monkeypatch.setattr(headless_module, "_RUNTIME_SIGNALS_TIMEOUT_S", 0.05)
    state = new_state()
    collector = _collector(state)
    stuck = _Response(f"{SITE}/x", 200, [("Server", "nginx/1.24.0")])
    stuck.wait = asyncio.Event()
    collector._observe_response(stuck)
    await asyncio.wait_for(collector._finish_observations(None), 5)
    await asyncio.wait_for(collector._read_runtime_signals(_Page(asyncio.Event)), 5)  # type: ignore[arg-type]
    await collector._read_runtime_signals(_Page(RuntimeError("closed")))  # type: ignore[arg-type]
    await asyncio.sleep(0)
    assert not collector._observation_tasks and not state.incomplete
    report = build_server_info(state)
    assert report is not None and "front/nginx" in products(report), "the headers were read before"


@pytest.mark.asyncio
async def test_signals_of_the_page() -> None:
    state = new_state()
    collector = _collector(state)
    page = _Page([["React", "18.3.1"], ["evil", "1.0"], "x"])
    await collector._read_runtime_signals(page)  # type: ignore[arg-type]
    assert page.scripts == [RUNTIME_SIGNALS_SCRIPT]
    report = build_server_info(state)
    assert report is not None and list(products(report)) == ["client/react"]
    assert "token" not in report.model_dump_json()


@pytest.mark.asyncio
async def test_without_an_observer_nothing_is_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(headless_module, "ValidatingSocksProxy", _FakeSocksProxy)
    off = HeadlessCollector(CrawlerConfig(), AuthConfig())
    off.bind_response_observer(observer_for(new_state(enabled=False)))
    page, response = _Page([]), _Response(f"{SITE}/", 200, [])
    off._observe_response(response)
    await off._read_runtime_signals(page)  # type: ignore[arg-type]
    assert off._response_observer is None and not page.scripts and not response.asked
    assert (await off._ensure_socks_proxy()).on_connected is None

    on = HeadlessMultiPageCollector(CrawlerConfig(), AuthConfig())
    observer = observer_for(new_state())
    on.bind_response_observer(observer)
    assert (await on._collector._ensure_socks_proxy()).on_connected == observer.observe_peer


@pytest.mark.skipif(not _chromium_installed(), reason="Playwright Chromium is not installed")
def test_a_scan_with_a_real_browser(tmp_path: Path) -> None:
    def scan(url: str, enabled: bool) -> Report:
        config = Config(server_info=ServerInfoConfig(enabled=enabled))
        config.cache_dir, config.job_id = tmp_path / str(enabled), "browser"
        report = asyncio.run(BundleInspector(config).scan([url]))
        assert isinstance(report, Report)
        return report

    with SiteServer() as site:
        report = scan(site.url, True)
        requests = Counter(request[:2] for request in site.requests)
        site.requests.clear()
        without = scan(site.url, False)
        assert Counter(request[:2] for request in site.requests) == requests
        origin = site.url.rstrip("/")
    assert without.server_info is None and len(without.findings) == len(report.findings)
    assert report.server_info is not None and report.server_info.state == "collected"
    found = products(report.server_info, origin)
    assert found["client/react"].version.text == "18.3.1", "the name in the open page"
    assert found["front/nginx"].level == "confirmed" and found["app/php"].version.text == "8.2.1"
    (host,) = report.server_info.hosts
    assert [address.ip for address in host.addresses] == ["127.0.0.1"]
    seen = {entry.signature_id: entry.lanes for entry in host.evidence}
    assert "headless" in seen["http.header.server-nginx"] and seen["js.runtime.react"] == ["headless"]
    assert "headless" in seen["app.cookie.phpsessid"]
