"""FIX-R4G R4-06 (static): a crawl redirect hop that would end the session is never followed.

R4 reproduced it with `/sr/go` -> `302 Location: /sr/logout`: the link to `/sr/logout` itself was
filtered, but `get_with_safe_redirects` followed the hop with the crawl's cookies and auth headers.
Every redirect hop of a page request is now judged by the session-ending predicate before it is
requested; the page fetch ends as a policy-blocked terminal failure. The original URL is the
caller's decision (seed or an already filtered link) and is not re-judged.
"""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest

from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.collector.static import MultiPageStaticCollector, StaticCollector
from bundleInspector.config import AuthConfig, CrawlerConfig, ScopeConfig, ThirdPartyPolicy
from bundleInspector.core.safe_http import UnsafeRequestTarget, get_with_safe_redirects

ORIGIN = "https://app.example"


def _scope() -> ScopePolicy:
    return ScopePolicy(ScopeConfig(third_party_policy=ThirdPartyPolicy.ANALYZE))


class _Site:
    """An httpx client double serving pages and redirects; records every request it sees."""

    def __init__(self, pages: dict[str, str], redirects: dict[str, str]) -> None:
        self.pages = pages
        self.redirects = redirects
        self.calls: list[tuple[str, dict[str, str]]] = []

    async def get(self, url: str, headers: dict[str, str] | None = None) -> httpx.Response:
        self.calls.append((url, dict(headers or {})))
        request = httpx.Request("GET", url, headers=headers)
        path = httpx.URL(url).raw_path.decode("ascii")
        if path in self.redirects:
            return httpx.Response(302, headers={"location": self.redirects[path]}, request=request)
        if path in self.pages:
            return httpx.Response(
                200, text=self.pages[path], headers={"content-type": "text/html"}, request=request
            )
        return httpx.Response(404, text="nf", request=request)

    @property
    def paths(self) -> list[str]:
        return [httpx.URL(url).raw_path.decode("ascii") for url, _headers in self.calls]


def _refusal(reason: str) -> Callable[[str], str | None]:
    return lambda url: reason if "logout" in url else None


async def test_a_refused_redirect_hop_is_never_requested() -> None:
    site = _Site({"/sr/logout": "bye"}, {"/sr/go": "/sr/logout"})

    with pytest.raises(UnsafeRequestTarget) as raised:
        await get_with_safe_redirects(
            site, f"{ORIGIN}/sr/go", allow_private_ips=False, follow_redirects=True, max_redirects=5,
            redirect_refusal=_refusal("redirect target would end the session"),
        )

    assert raised.value.url == f"{ORIGIN}/sr/logout"
    assert raised.value.reason == "redirect target would end the session"
    assert site.paths == ["/sr/go"]


async def test_the_refusal_judges_hops_only_and_is_optional() -> None:
    site = _Site({"/sr/logout": "bye", "/home": "home"}, {"/sr/go": "/sr/logout", "/go-home": "/home"})

    # The original URL is the caller's decision.
    direct = await get_with_safe_redirects(
        site, f"{ORIGIN}/sr/logout", allow_private_ips=False, follow_redirects=True, max_redirects=5,
        redirect_refusal=_refusal("refused"),
    )
    # An ordinary hop is followed; without a refusal every hop is (the earlier behaviour).
    ordinary = await get_with_safe_redirects(
        site, f"{ORIGIN}/go-home", allow_private_ips=False, follow_redirects=True, max_redirects=5,
        redirect_refusal=_refusal("refused"),
    )
    unchanged = await get_with_safe_redirects(
        site, f"{ORIGIN}/sr/go", allow_private_ips=False, follow_redirects=True, max_redirects=5,
    )

    assert [direct.status_code, ordinary.status_code, unchanged.status_code] == [200, 200, 200]
    assert site.paths == ["/sr/logout", "/go-home", "/home", "/sr/go", "/sr/logout"]


async def test_redirects_disabled_never_consult_the_refusal() -> None:
    consulted: list[str] = []
    site = _Site({}, {"/sr/go": "/sr/logout"})

    response = await get_with_safe_redirects(
        site, f"{ORIGIN}/sr/go", allow_private_ips=False, follow_redirects=False, max_redirects=5,
        redirect_refusal=lambda url: consulted.append(url) or "refused",
    )

    assert response.status_code == 302
    assert consulted == [] and site.paths == ["/sr/go"]


@pytest.mark.parametrize(
    "location",
    ["/sr/logout", "/session/delete?next=/", "/users/me/delete", f"{ORIGIN}/auth/invalidate", "/deauth"],
)
async def test_static_page_fetch_refuses_a_session_ending_redirect_hop(location) -> None:
    site = _Site({"/sr/logout": "bye"}, {"/sr/go": location})
    collector = StaticCollector(CrawlerConfig(), AuthConfig(cookies={"sid": "session-cookie"}))
    collector._client = site

    refs = [ref async for ref in collector.collect(f"{ORIGIN}/sr/go", _scope())]

    assert refs == []
    assert site.paths == ["/sr/go"]
    failure = collector.terminal_failures[-1]
    assert failure["code"] == "static_request_policy_blocked"
    assert failure["reason"] == "redirect target would end the session"
    assert failure["url"].endswith(location.split(ORIGIN)[-1])


async def test_static_crawl_reproduction_of_r4_06_never_loads_the_logout_page() -> None:
    # R4 `/sr/`: a direct logout link and a link that redirects to it.
    pages = {
        "/sr/": '<html><body><a href="/sr/go">continue</a><a href="/sr/logout">sign out</a>'
                '<a href="/sr/about">about</a><script src="/sr/app.js"></script></body></html>',
        "/sr/logout": "<html><body>bye</body></html>",
        "/sr/about": "<html><body>about</body></html>",
    }
    site = _Site(pages, {"/sr/go": "/sr/logout"})
    crawler = MultiPageStaticCollector(CrawlerConfig(max_depth=1), AuthConfig(cookies={"sid": "session-cookie"}))
    crawler._collector._client = site

    refs = [ref async for ref in crawler.collect(f"{ORIGIN}/sr/", _scope())]

    assert [ref.url for ref in refs] == [f"{ORIGIN}/sr/app.js"]
    assert "/sr/logout" not in site.paths
    assert site.paths == ["/sr/", "/sr/go", "/sr/about"]
    assert {(failure["url"], failure["code"]) for failure in crawler.terminal_failures} == {
        (f"{ORIGIN}/sr/logout", "static_request_policy_blocked"),
    }
    # Every request the crawl made carried the session; none of them ended it.
    assert all(headers.get("Cookie") == "sid=session-cookie" for _url, headers in site.calls)


async def test_an_ordinary_redirect_hop_is_still_followed_by_the_crawl() -> None:
    pages = {"/": '<html><a href="/old-home">home</a></html>', "/home": "<html><body>home</body></html>"}
    site = _Site(pages, {"/old-home": "/home"})
    crawler = MultiPageStaticCollector(CrawlerConfig(max_depth=1))
    crawler._collector._client = site

    _ = [ref async for ref in crawler.collect(f"{ORIGIN}/", _scope())]

    assert site.paths == ["/", "/old-home", "/home"]
    assert crawler.terminal_failures == [] and crawler._collector.terminal_failures == []
