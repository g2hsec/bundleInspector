"""FIX-G R2-07: navigation that would end the scan's session is never started by the scanner.

The filter reads a target as words, so a session-ending word may sit anywhere in a segment
(`do-logout`, `logout-all`, `logoutAll`, `logout.html`) and also covers ended / destroyed
sessions, revocations and account deletion - while words that only contain the letters stay
navigable. It applies to every navigation candidate: routes the bundles declare, the page's
`<a href>` links, pages of a multi-page crawl, state restored from an earlier run and the
targets / names of interactive elements.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from bundleInspector.collector import headless as headless_module
from bundleInspector.collector.headless import HeadlessCollector, HeadlessMultiPageCollector
from bundleInspector.config import CrawlerConfig
from bundleInspector.core.security import is_session_ending_label, is_session_ending_target
from tests.test_collector.test_wpg_headless_exploration import (
    CACHEABLE,
    ORIGIN,
    _Browser,
    _collect,
    _collector,
    _Document,
    _Proxy,
    _scope,
    _spa,
)

_REAL_SLEEP = asyncio.sleep

SESSION_ENDING = [
    "/logout",
    "/logout-all",
    "/logout_all",
    "/logoutAll",
    "/logout.html",
    "/do-logout",
    "/doLogout",
    "/auth/signout-all",
    "/log-off",
    "/log_off",
    "/sign-out",
    "/signOff",
    "/LOGOUT",
    "/api/v1/logoutAll",
    "/sso/logoff.aspx",
    "/user/logout2",
    "/session/end",
    "/session/destroy",
    "/sessions/42/destroy",
    "/end-session",
    "/endSession",
    "/connect/endsession",
    "/oauth/revoke",
    "/tokens/abc/revoke",
    "/revoke-token",
    "/account/delete",
    "/accounts/42/delete",
    "/delete-account",
    "/deleteAccount",
    "/settings/account/close",
    "/account/deactivate",
    "/index.php?action=logout",
    "/app#/logout",
    "/%6Cogout",
    "logout",
    "../logout",
    f"{ORIGIN}/logout?next=/",
]
NAVIGABLE = [
    "/catalog",
    "/blog/logo-design",
    "/dialog",
    "/signup",
    "/sign-up",
    "/login",
    "/logo",
    "/blog/logs",
    "/logistics/outbound",
    "/backlog/outline",
    "/blogout",
    "/catalogout",
    "/sessions",
    "/session-timeout-help",
    "/account",
    "/account/settings",
    "/accounting/close-period",
    "/revoked-certs",
    "/delete",
    "/endpoint",
    "https://logout.example.com/home",
]


@pytest.fixture(autouse=True)
def _simulated_browser(monkeypatch):
    async def turn(_seconds: float) -> None:
        await _REAL_SLEEP(0)

    monkeypatch.setattr(headless_module, "PLAYWRIGHT_AVAILABLE", True)
    monkeypatch.setattr(headless_module, "ValidatingSocksProxy", _Proxy)
    monkeypatch.setattr(
        headless_module,
        "is_url_safe",
        lambda url, resolve_dns=True, allow_private_ips=False: (True, "OK"),
    )
    monkeypatch.setattr(headless_module.asyncio, "sleep", turn)


@pytest.mark.parametrize("target", SESSION_ENDING)
def test_session_ending_targets_are_recognised_anywhere_in_a_segment(target: str) -> None:
    assert is_session_ending_target(target) is True


@pytest.mark.parametrize("target", NAVIGABLE)
def test_look_alike_targets_stay_navigable(target: str) -> None:
    assert is_session_ending_target(target) is False


@pytest.mark.parametrize(
    ("label", "ends"),
    [
        ("Log out", True),
        ("Sign Out", True),
        ("Logout", True),
        ("logout-btn", True),
        ("Delete my account", True),
        ("End session", True),
        ("Revoke access", True),
        ("Close", False),
        ("Sign up", False),
        ("Login", False),
        ("Blog outline", False),
        ("dialog-close", False),
        ("Settings", False),
    ],
)
def test_element_names_announcing_a_session_ending_action(label: str, ends: bool) -> None:
    assert is_session_ending_label(label) is ends


def _declaring_site() -> Any:
    routes = (
        "/logout", "/logout-all", "/logout_all", "/logoutAll", "/logout.html", "/do-logout",
        "/auth/signout-all", "/log-off", "/session/end", "/session/destroy", "/oauth/revoke",
        "/account/delete", "/delete-account", "/catalog", "/dialog", "/blog/logo-design",
    )
    bundle = "var routes=[" + ",".join(
        f'{{path:"{route}",component:C}}' for route in routes
    ) + "];"
    return _spa(
        scripts={"/static/main.js": (bundle.encode(), CACHEABLE)},
        views={},
        shell=_Document(scripts=("/static/main.js",)),
    )


async def test_declared_session_ending_routes_are_never_opened() -> None:
    site = _declaring_site()
    collector, browser, _ = _collector(site, max_route_exploration=50)

    await _collect(collector)

    opened = browser.page.in_app + browser.page.goto_calls[1:]
    assert sorted(opened) == sorted(
        [f"{ORIGIN}/blog/logo-design", f"{ORIGIN}/catalog", f"{ORIGIN}/dialog"]
    )
    assert all(not is_session_ending_target(path) for _method, path in site.hits)


async def test_page_links_that_end_the_session_are_never_clicked() -> None:
    links = ("/logout", "/logout-all", "/account/delete", "/index.php?action=logout", "/catalog")
    site = _spa(
        documents={"/": _Document(scripts=("/static/main.js",), links=links, router=False)},
        scripts={"/static/main.js": (b"var x=1;", CACHEABLE)},
        views={},
        shell=_Document(),
    )
    collector, browser, _ = _collector(site)

    await _collect(collector)

    assert browser.page.clicks == ["/catalog"]
    assert [path for _method, path in site.hits if path != "/static/main.js"] == ["/", "/catalog"]


async def test_restored_state_never_opens_a_queued_or_pending_session_ending_route() -> None:
    site = _spa(views={})
    collector, browser, _ = _collector(site)
    collector.load_resume_state({
        "route_links": ["/logout-all", "/catalog"],
        "next_route_index": 0,
        "route_links_complete": True,
        "current_route_url": f"{ORIGIN}/logout-all",
        "route_return_pending": True,
    })
    page = await (await browser.new_context()).new_page()

    await collector._explore_routes(page, f"{ORIGIN}/", _scope())

    assert f"{ORIGIN}/logout-all" not in page.goto_calls + page.in_app
    assert page.in_app == [f"{ORIGIN}/catalog"]
    assert collector.export_resume_state()["next_route_index"] == 2


async def test_multi_page_crawl_never_opens_a_session_ending_page() -> None:
    site = _spa(
        documents={
            "/": _Document(scripts=("/static/main.js",), links=("/logout", "/settings/", "/do-logout")),
            "/settings/": _Document(scripts=("/static/main.js",)),
            "/logout": _Document(),
            "/do-logout": _Document(),
        },
        scripts={"/static/main.js": (b"var x=1;", CACHEABLE)},
        views={},
    )
    crawler = HeadlessMultiPageCollector(
        CrawlerConfig(
            use_headless=True,
            max_depth=1,
            page_timeout=5,
            headless_wait_time=0,
            max_retries=0,
            explore_routes=False,
        )
    )
    browser = _Browser(site)
    crawler._collector._browser = browser

    _ = [ref async for ref in crawler.collect(f"{ORIGIN}/", _scope())]

    documents = [path for method, path in site.hits if method == "GET" and not path.endswith(".js")]
    assert documents == ["/", "/settings/"]
    assert crawler._filter_page_links(
        [f"{ORIGIN}/logout", f"{ORIGIN}/catalog", f"{ORIGIN}/account/delete"], f"{ORIGIN}/", _scope()
    ) == [f"{ORIGIN}/catalog"]


async def test_crawl_restored_with_a_queued_session_ending_page_skips_it() -> None:
    site = _spa(
        documents={"/": _Document(), "/catalog/": _Document(), "/logout/": _Document()},
        scripts={},
        views={},
    )
    crawler = HeadlessMultiPageCollector(
        CrawlerConfig(use_headless=True, max_depth=1, page_timeout=5, headless_wait_time=0,
                      max_retries=0, explore_routes=False)
    )
    crawler._collector._browser = _Browser(site)
    crawler._visited_urls = {f"{ORIGIN}/"}
    crawler._pending_pages = [(f"{ORIGIN}/logout/", 1), (f"{ORIGIN}/catalog/", 1)]
    crawler._pending_page_index = 0
    crawler._resume_loaded = True

    _ = [ref async for ref in crawler.collect(f"{ORIGIN}/", _scope())]

    assert ("GET", "/logout/") not in site.hits
    assert ("GET", "/catalog/") in site.hits


class _Element:
    def __init__(self, target: Any, *, fail: bool = False) -> None:
        self.target = target
        self.fail = fail
        self.click_count = 0

    async def evaluate(self, _script: str) -> Any:
        if self.fail:
            raise RuntimeError("Element is not attached to the DOM")
        return self.target

    async def click(self) -> None:
        self.click_count += 1


class _ElementPage:
    def __init__(self, elements: list[Any]) -> None:
        self.elements = elements
        self.url = f"{ORIGIN}/"

    async def query_selector_all(self, selector: str) -> list[Any]:
        return self.elements if selector == HeadlessCollector._INTERACTIVE_SELECTORS[0] else []


async def test_interactive_elements_that_end_the_session_are_not_clicked() -> None:
    elements = [
        _Element({"href": f"{ORIGIN}/logout", "action": "", "label": "Account"}),
        _Element({"href": "", "action": f"{ORIGIN}/account/delete", "label": "Confirm"}),
        _Element({"href": "", "action": "", "label": "Sign out of all devices"}),
        _Element({"href": "", "action": "", "label": "Open reports"}),
        _Element(None, fail=True),
    ]
    collector = HeadlessCollector(CrawlerConfig(interactive_clicking=True))

    await collector._click_interactive_elements(_ElementPage(elements))

    assert [element.click_count for element in elements] == [0, 0, 0, 1, 0]
    assert collector._interactive_complete is True
    assert collector.export_resume_state()["interactive_selector_index"] == len(
        HeadlessCollector._INTERACTIVE_SELECTORS
    )
