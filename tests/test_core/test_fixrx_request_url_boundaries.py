"""FIX-RX: a target-chosen URL that no HTTP request can carry never ends a collection.

Before FIX-RX (reproduced with .test-tmp/rx/{url_helpers,resolve,url_surrogate,invalid_url,
crawl}_probe.py):
* `resolve_and_validate_host` and the pinned backend's `_resolve_validated_addresses` raised a raw
  UnicodeError for a host whose IDNA encoding fails (a label over 63 characters, an empty label, a
  surrogate code point): `socket.getaddrinfo` encodes the host before any query and raises
  UnicodeError, which is neither `socket.gaierror` nor an httpx exception;
* `normalize_url` kept the UTF-16 surrogate code points of a JS string value, and httpx raised
  UnicodeEncodeError building the request;
* in-scope page links and redirect targets httpx cannot build a request for (an `xn--` label the
  `idna` package rejects, an over-long IDNA label) raised idna InvalidCodepoint / httpx InvalidURL
  out of `get_with_safe_redirects`: the static and manifest collectors only handle httpx request
  errors, so one such link or redirect ended the whole multi-page crawl. httpx builds the follow-up
  request of EVERY redirect response (for `response.next_request`, even with redirects disabled),
  so a hostile `Location` raised from inside the request itself;
* `UnsafeRequestTarget(url, ...)` itself raised InvalidURL for such a URL (`http://[::1/x`);
* a `<base href>` a browser's URL parser rejects (port 99999 or `abc`, host `999.999.999.999`, an
  invalid `xn--` label) was applied anyway: every relative script of the page resolved to an
  address no request can reach, while a browser keeps the document URL and loads them.

Every test is hermetic: name resolution is replaced by a fake that applies the IDNA encoding
`socket.getaddrinfo` applies first and fails the test for any name that would be queried, and HTTP
goes to `httpx.MockTransport`.
"""

from __future__ import annotations

import asyncio
import html
import json
import socket
from typing import Any

import httpcore
import httpx
import pytest
from bs4 import BeautifulSoup

from bundleInspector.collector.scope import ScopePolicy, normalize_url
from bundleInspector.collector.static import (
    MultiPageStaticCollector,
    StaticCollector,
    _document_resolution_base,
)
from bundleInspector.config import CrawlerConfig
from bundleInspector.core.safe_http import (
    ResponseTooLarge,
    UnsafeNetworkTarget,
    UnsafeRequestTarget,
    _resolve_validated_addresses,
    build_pinned_transport,
    can_form_request,
    get_with_safe_redirects,
)
from bundleInspector.core.security import is_url_safe, resolve_and_validate_host
from bundleInspector.core.text_decode import has_surrogate_code_point
from tests.fixtures.fixrx_hostile_corpus import (
    ENDPOINT,
    HOSTILE_VALUES,
    LARGE_HOSTILE_VALUES,
    SECRET,
)

_HIGH = chr(0xD800)
_LOW = chr(0xDC00)
_REPLACEMENT = chr(0xFFFD)
_UMLAUT_LABEL = chr(0xFC) * 64
_BAD_PUNYCODE_HOST = "xn--zz-zzzzzzzzz.example.com"
_IDNA_INVALID_HOSTS = [
    pytest.param("a" * 64 + ".example.com", id="label_64"),
    pytest.param("a..example.com", id="empty_label"),
    pytest.param("ex" + _HIGH + "ample.com", id="surrogate"),
    pytest.param(_UMLAUT_LABEL + ".example.com", id="unicode_label_64"),
]
_UNBUILDABLE_URLS = [
    pytest.param("https://" + _BAD_PUNYCODE_HOST + "/", id="bad_punycode_label"),
    pytest.param("https://" + _UMLAUT_LABEL + ".example.com/", id="unicode_label_64"),
    pytest.param("https://example.com/chunk-" + _HIGH + ".js", id="surrogate_path"),
]


@pytest.fixture(autouse=True)
def _no_name_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: Any, *_args: Any, **_kwargs: Any) -> Any:
        if isinstance(host, str):
            host.encode("idna")  # what CPython's getaddrinfo does before any query
        raise AssertionError(f"unexpected DNS query for {host!r}")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)


@pytest.mark.parametrize("host", _IDNA_INVALID_HOSTS)
def test_idna_invalid_hosts_are_unresolvable_not_raised(host: str) -> None:
    assert resolve_and_validate_host(host) is False

    safe, reason = is_url_safe(f"https://{host}/static/app.js")

    assert safe is False
    assert reason.startswith("Resolved IP is blocked for:")


@pytest.mark.parametrize("host", _IDNA_INVALID_HOSTS)
def test_pinned_resolution_of_idna_invalid_hosts_is_a_connect_error(host: str) -> None:
    with pytest.raises(UnsafeNetworkTarget) as caught:
        _resolve_validated_addresses(host, 443, False)

    assert isinstance(caught.value, httpcore.ConnectError)
    assert isinstance(caught.value.__cause__, UnicodeError)


def test_pinned_transport_maps_an_idna_invalid_host_to_an_httpx_connect_error() -> None:
    async def fetch() -> None:
        transport = build_pinned_transport(allow_private_ips=False, max_connections=1)
        async with httpx.AsyncClient(transport=transport) as client:
            await client.get("https://" + "a" * 64 + ".example.com/static/app.js")

    with pytest.raises(httpx.ConnectError):
        asyncio.run(fetch())


@pytest.mark.parametrize(
    ("raw", "base", "expected"),
    [
        pytest.param(
            "https://example.com/chunk-" + _HIGH + ".js",
            None,
            "https://example.com/chunk-" + _REPLACEMENT + ".js",
            id="lone_high",
        ),
        pytest.param(
            "./chunk-" + _HIGH + ".js",
            "https://example.com/static/app.js",
            "https://example.com/static/chunk-" + _REPLACEMENT + ".js",
            id="relative_lone_high",
        ),
        pytest.param(
            "https://example.com/" + chr(0xD83D) + chr(0xDE00) + ".js",
            None,
            "https://example.com/" + chr(0x1F600) + ".js",
            id="escaped_pair",
        ),
        pytest.param(
            "chunk.js",
            "https://example.com/" + _HIGH + "/app.js",
            "https://example.com/" + _REPLACEMENT + "/chunk.js",
            id="surrogate_base",
        ),
        pytest.param(
            "https://example.com/a.js?q=" + _LOW,
            None,
            "https://example.com/a.js?q=" + _REPLACEMENT,
            id="lone_low_query",
        ),
    ],
)
def test_normalize_url_returns_scalar_value_urls_a_request_can_carry(
    raw: str, base: str | None, expected: str
) -> None:
    normalized = normalize_url(raw, base) if base is not None else normalize_url(raw)

    assert normalized == expected
    assert not has_surrogate_code_point(normalized)
    assert httpx.Request("GET", normalized).url.host == "example.com"


def test_normalize_url_leaves_scalar_value_urls_unchanged() -> None:
    url = "https://example.com/static/" + chr(0xE9) + "t" + chr(0xE9) + ".js?q=1"

    assert normalize_url(url) == url


@pytest.mark.parametrize("url", [*_UNBUILDABLE_URLS, pytest.param("http://[::1/x", id="open_ipv6")])
def test_policy_exceptions_name_unbuildable_urls_without_raising(url: str) -> None:
    blocked = UnsafeRequestTarget(url, "probe")
    too_large = ResponseTooLarge(url, 10)

    assert (blocked.url, blocked.reason) == (url, "probe")
    assert (too_large.url, too_large.max_bytes) == (url, 10)
    assert isinstance(blocked, httpx.RequestError)
    assert isinstance(too_large, httpx.RequestError)


def test_policy_exceptions_still_carry_the_request_of_a_buildable_url() -> None:
    blocked = UnsafeRequestTarget("https://example.com/a.js", "probe")

    assert blocked.request.url == httpx.URL("https://example.com/a.js")


def _get(
    url: str,
    handler: Any,
    *,
    follow_redirects: bool = True,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    async def run() -> httpx.Response:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await get_with_safe_redirects(
                client,
                url,
                allow_private_ips=False,
                follow_redirects=follow_redirects,
                max_redirects=3,
                headers_for_url=(lambda _url: headers) if headers else None,
                max_response_bytes=1_000_000,
            )

    return asyncio.run(run())


@pytest.mark.parametrize("url", _UNBUILDABLE_URLS)
def test_get_with_safe_redirects_refuses_urls_no_request_can_carry(url: str) -> None:
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(200, request=request)

    with pytest.raises(UnsafeRequestTarget) as caught:
        _get(url, handler)

    assert (caught.value.url, caught.value.reason) == (url, "URL cannot form an HTTP request")
    assert sent == []


@pytest.mark.parametrize("follow_redirects", [True, False])
def test_redirect_location_no_request_can_carry_is_a_policy_refusal(follow_redirects: bool) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://example.com/r"
        return httpx.Response(
            302, headers={"location": "https://" + _BAD_PUNYCODE_HOST + "/x"}, request=request
        )

    with pytest.raises(UnsafeRequestTarget) as caught:
        _get("https://example.com/r", handler, follow_redirects=follow_redirects)

    assert caught.value.url == "https://example.com/r"
    assert caught.value.reason == "redirect location cannot form an HTTP request"


def test_unformable_configured_headers_are_not_reported_as_a_target_redirect() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no request can be sent with these headers")

    with pytest.raises(UnicodeError):
        _get("https://example.com/", handler, headers={"X-Token": "caf" + chr(0xE9)})


def test_multi_page_crawl_keeps_collecting_past_links_no_request_can_carry() -> None:
    page = (
        '<html><body><script src="/static/app.js"></script>'
        '<a href="https://' + _BAD_PUNYCODE_HOST + '/">a</a>'
        '<a href="https://' + _UMLAUT_LABEL + '.example.com/">b</a>'
        '<a href="/redirect-to-bad">c</a>'
        '<a href="/next">next</a></body></html>'
    ).encode("utf-8")
    next_page = b'<html><body><script src="/static/next.js"></script></body></html>'
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested.append(url)
        html = {"content-type": "text/html; charset=utf-8"}
        if url == "https://example.com/":
            return httpx.Response(200, headers=html, content=page, request=request)
        if url == "https://example.com/next":
            return httpx.Response(200, headers=html, content=next_page, request=request)
        if url == "https://example.com/redirect-to-bad":
            location = "https://" + _BAD_PUNYCODE_HOST + "/r"
            return httpx.Response(302, headers={"location": location}, request=request)
        return httpx.Response(404, request=request)

    collector = MultiPageStaticCollector(CrawlerConfig(max_depth=1, max_pages=20, max_retries=0))
    collector._collector._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def crawl() -> list[str]:
        scope = ScopePolicy.from_seed_urls(["https://example.com/"])
        try:
            return [ref.url async for ref in collector.collect("https://example.com/", scope)]
        finally:
            await collector._collector._client.aclose()

    urls = asyncio.run(crawl())

    assert urls == ["https://example.com/static/app.js", "https://example.com/static/next.js"]
    assert requested == [
        "https://example.com/",
        "https://example.com/redirect-to-bad",
        "https://example.com/next",
    ]
    blocked = {
        (failure["url"], failure["code"], failure["reason"])
        for failure in collector.terminal_failures
    }
    assert blocked == {
        (
            "https://" + _BAD_PUNYCODE_HOST + "/",
            "static_request_policy_blocked",
            "URL cannot form an HTTP request",
        ),
        (
            "https://" + _UMLAUT_LABEL + ".example.com/",
            "static_request_policy_blocked",
            "URL cannot form an HTTP request",
        ),
        (
            "https://example.com/redirect-to-bad",
            "static_request_policy_blocked",
            "redirect location cannot form an HTTP request",
        ),
    }
    assert collector.retryable_failures == []


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        pytest.param("https://example.com/static/app.js", True, id="ordinary"),
        pytest.param("https://example.com:65535/static/app.js", True, id="port_65535"),
        pytest.param("https://" + "a" * 64 + ".example.com/", True, id="ascii_label_64"),
        pytest.param("https://example.com:65536/static/app.js", False, id="port_65536"),
        pytest.param("https://example.com:99999/static/app.js", False, id="port_99999"),
        pytest.param("https://example.com:abc/static/app.js", False, id="port_alpha"),
        pytest.param("http://999.999.999.999/static/app.js", False, id="ipv4_overflow"),
        *(pytest.param(*param.values, False, id=param.id) for param in _UNBUILDABLE_URLS),
    ],
)
def test_can_form_request_matches_what_a_request_can_carry(url: str, expected: bool) -> None:
    assert can_form_request(url) is expected


def test_get_with_safe_redirects_refuses_a_port_outside_the_tcp_range() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("no request may be sent to port 99999")

    with pytest.raises(UnsafeRequestTarget) as caught:
        _get("https://example.com:99999/", handler)

    assert caught.value.reason == "URL cannot form an HTTP request"


_INVALID_BASES = [
    pytest.param("https://example.com:99999/assets/", id="port_99999"),
    pytest.param("https://example.com:abc/assets/", id="port_alpha"),
    pytest.param("https://example.com:" + "9" * 5000 + "/assets/", id="port_digits_5000"),
    pytest.param("http://999.999.999.999/assets/", id="ipv4_overflow"),
    pytest.param("https://xn--zz-zzzzzzzzz.com/assets/", id="bad_punycode_label"),
    pytest.param("https://ex" + _REPLACEMENT + "ample.com/assets/", id="replacement_host"),
]


def _page_with_base(base: str) -> str:
    return (
        f'<html><head><base href="{html.escape(base, quote=True)}"></head><body>'
        '<script src="/static/app.js"></script>'
        '<script src="vendor.js"></script></body></html>'
    )


@pytest.mark.parametrize("base", _INVALID_BASES)
def test_base_href_a_browser_rejects_keeps_the_document_url(base: str) -> None:
    soup = BeautifulSoup(_page_with_base(base), "lxml")

    assert _document_resolution_base(soup, "https://example.com/app/page") == (
        "https://example.com/app/page"
    )


def test_valid_base_href_still_applies() -> None:
    soup = BeautifulSoup(_page_with_base("https://cdn.example.com/assets/"), "lxml")

    assert _document_resolution_base(soup, "https://example.com/app/page") == (
        "https://cdn.example.com/assets/"
    )


@pytest.mark.parametrize("base", _INVALID_BASES)
def test_static_collector_resolves_scripts_like_a_browser_under_an_invalid_base(base: str) -> None:
    page = _page_with_base(base).encode("utf-8")

    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://example.com/app/page"
        headers = {"content-type": "text/html; charset=utf-8"}
        return httpx.Response(200, headers=headers, content=page, request=request)

    collector = StaticCollector(CrawlerConfig(max_retries=0))
    collector._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    async def collect() -> list[str]:
        scope = ScopePolicy.from_seed_urls(["https://example.com/"])
        try:
            return [ref.url async for ref in collector.collect("https://example.com/app/page", scope)]
        finally:
            await collector._client.aclose()

    assert asyncio.run(collect()) == [
        "https://example.com/static/app.js",
        "https://example.com/app/vendor.js",
    ]


_ATTRIBUTE_VALUES = {
    **HOSTILE_VALUES,
    **{
        name: value
        for name, (value, _context) in LARGE_HOSTILE_VALUES.items()
        if len(value) <= 300_000
    },
}


def _hostile_attribute_page(value: str) -> bytes:
    attr = html.escape(value, quote=True)
    next_data = json.dumps({"buildId": value, "assetPrefix": value, "page": value})
    importmap = json.dumps({"imports": {"x": value, value[:64]: "/static/y.js"}})
    body = (
        "<!doctype html><html><head>"
        f'<meta http-equiv="refresh" content="0;url={attr}">'
        f'<link rel="preload" as="script" href="{attr}">'
        f'<link rel="modulepreload" href="{attr}">'
        f'<link rel="{attr}" href="/static/link.js">'
        f'<script type="importmap">{importmap.replace("</", "<" + chr(92) + "/")}</script>'
        '<script id="__NEXT_DATA__" type="application/json">'
        f'{next_data.replace("</", "<" + chr(92) + "/")}</script>'
        "</head><body>"
        '<script src="/static/app.js"></script>'
        f'<script src="/_next/static/{attr}/_ssgManifest.js"></script>'
        f'<script src="{attr}" integrity="{attr}" nonce="{attr}" type="module"></script>'
        f'<script type="{attr}">var a = 1;</script>'
        f'<a href="{attr}">x</a><a href="/next?{attr}">y</a>'
        f'<script>var key = "{SECRET}"; fetch("{ENDPOINT}");</script>'
        "</body></html>"
    )
    # A lone surrogate reaches the wire as ill-formed UTF-8, as a hostile server would send it.
    return body.encode("utf-8", "surrogatepass")


@pytest.mark.parametrize("name", sorted(_ATTRIBUTE_VALUES))
def test_static_collectors_are_total_over_hostile_attribute_values(name: str) -> None:
    page = _hostile_attribute_page(_ATTRIBUTE_VALUES[name])

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "https://example.com/":
            headers = {"content-type": "text/html; charset=utf-8"}
            return httpx.Response(200, headers=headers, content=page, request=request)
        return httpx.Response(404, request=request)

    async def collect(collector: StaticCollector | MultiPageStaticCollector) -> list[Any]:
        inner = collector._collector if isinstance(collector, MultiPageStaticCollector) else collector
        inner._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
        scope = ScopePolicy.from_seed_urls(["https://example.com/"])
        try:
            return [ref async for ref in collector.collect("https://example.com/", scope)]
        finally:
            await inner._client.aclose()

    for collector in (
        StaticCollector(CrawlerConfig(max_retries=0)),
        MultiPageStaticCollector(CrawlerConfig(max_depth=1, max_pages=5, max_retries=0)),
    ):
        refs = asyncio.run(collect(collector))

        assert "https://example.com/static/app.js" in [ref.url for ref in refs]
        assert any(
            SECRET in (ref.inline_content or "") and ENDPOINT in (ref.inline_content or "")
            for ref in refs
        )
        assert not any(has_surrogate_code_point(ref.url) for ref in refs)
