"""Servers that hide, lie or stand behind others: what can be said, and what must be left open."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

import pytest

from bundleInspector.core.server_info.probes.http2 import h2_frame
from tests.fixtures.probe_server import (
    Asked,
    FakeServer,
    Lab,
    make_certificate,
    no_waiting,
    products,
    reply,
    server_context,
)
from tests.fixtures.server_info import MODIFIED, MODIFIED_AT, TOMCAT_404

EVERYTHING = [
    "icon", "notfound", "range", "tls", "methods", "rawhttp", "h2", "tls_anomaly", "confirm", "graphql", "waf"]
SCRIPT = "console.log('a file of the site');\n" * 8
NGINX_ETAG = [("Last-Modified", MODIFIED), ("ETag", f'"{MODIFIED_AT:x}-{len(SCRIPT):x}"')]
APACHE_ETAG = [("Last-Modified", MODIFIED), ("ETag", f'"{len(SCRIPT):x}-{MODIFIED_AT * 1_000_000 + 345_678:x}"')]
Headers = Iterable[tuple[str, str]]


@pytest.fixture(autouse=True)
def _fast(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)


def nginx_page(status: str, name: str = "nginx") -> str:
    return (f"<html>\r\n<head><title>{status}</title></head>\r\n<body>\r\n<center><h1>{status}</h1></center>\r\n"
            f"<hr><center>{name}</center>\r\n</body>\r\n</html>\r\n")


def apache_page(status: str, text: str) -> str:
    return ('<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n'
            f"<title>{status}</title>\n</head><body>\n<h1>{status[4:]}</h1>\n<p>{text}</p>\n</body></html>\n")


class Nginx:
    """What nginx does with ordinary and odd requests; the parts can be changed or left out."""

    def __init__(self, headers: Headers = (), *, own_pages: bool = False, spa: str = "") -> None:
        self.headers, self.own_pages, self.spa = list(headers), own_pages, spa

    def error(self, status: str) -> bytes:
        body = "<html><body>Something went wrong.</body></html>" if self.own_pages else nginx_page(status)
        return reply(int(status[:3]), body, self.headers, phrase=status[4:])

    def __call__(self, asked: Asked) -> bytes | None:
        version = asked.line.split()[-1]
        if version in {"HTTP/9.9", "HTTP/1.2"}:
            return self.error("505 HTTP Version Not Supported" if version == "HTTP/9.9" else "404 Not Found")
        if "host" not in asked.headers:
            return self.error("400 Bad Request")
        if len(asked.target) > 8000:
            return self.error("414 Request-URI Too Large")
        if asked.path == "/app.js":
            if "," in asked.headers.get("range", ""):
                part = (b"\r\n--00000000000000000017\r\nContent-Type: application/javascript\r\n"
                        b"Content-Range: bytes 0-0/280\r\n\r\nc")
                return reply(206, part * 2 + b"\r\n--00000000000000000017--\r\n", self.headers, phrase="Partial Content",
                             kind="multipart/byteranges; boundary=00000000000000000017")
            return reply(200, SCRIPT, [*NGINX_ETAG, ("Accept-Ranges", "bytes"), *self.headers], kind="application/javascript")
        if asked.method == "OPTIONS" and not self.spa:
            return self.error("405 Not Allowed")
        return reply(200, self.spa, self.headers) if self.spa else self.error("404 Not Found")


async def survey(
    answer: Callable[[Asked], Any], first: tuple[int, Headers, str] = (200, (), "<html><body>Hello</body></html>"), *,
    file: Headers | None = (), groups: Iterable[str] = EVERYTHING, context: Any = None, more: Any = None, **options: Any,
) -> tuple[Any, Lab, FakeServer]:
    """Collect the first page and one file as a scan does, then run the probes."""
    async with FakeServer(answer, context=context, **options) as server:
        lab = Lab(list(groups))
        status, headers, body = first
        await lab.collect(f"{server.origin}/", status, [("Content-Type", "text/html"), *headers], body)
        if file is not None:
            await lab.collect(f"{server.origin}/app.js", 200, [
                ("Content-Type", "application/javascript"), ("Content-Length", str(len(SCRIPT))), *headers, *file], SCRIPT)
        if more is not None:
            await more(lab, server)
        report = await lab.run()
        return report.hosts[0], lab, server


async def test_the_name_is_removed() -> None:
    host, _, server = await survey(Nginx(), file=NGINX_ETAG, groups=["notfound", "range", "methods", "rawhttp"])
    (nginx,) = host.products
    assert (nginx.product_id, nginx.layer, nginx.level, nginx.version) == ("nginx", "front", "confirmed", None)
    assert {"validator", "byterange", "parser_error_page"} <= set(nginx.families)
    assert len(server.asked) <= 3


async def test_the_name_is_wrong() -> None:
    def apache(asked: Asked) -> bytes:
        name = [("Server", "Microsoft-IIS/10.0")]
        if asked.method == "FOO":
            return reply(501, apache_page("501 Not Implemented", "FOO not supported for current URL."), [
                *name, ("Allow", "GET,POST,OPTIONS,HEAD")], phrase="Not Implemented")
        if asked.path == "/app.js":
            return reply(200, SCRIPT, [*name, *APACHE_ETAG], kind="application/javascript")
        return reply(404, apache_page("404 Not Found", "The requested URL was not found on this server."), name,
                     phrase="Not Found")

    host, _, _ = await survey(
        apache, (200, [("Server", "Microsoft-IIS/10.0")], "<html></html>"), file=APACHE_ETAG,
        groups=["notfound", "range", "methods", "rawhttp"])
    found = {product.product_id: product for product in host.products}
    # The operating system was only read from the same wrong name.
    assert {name: product.level for name, product in found.items()} == {"apache-httpd": "medium", "iis": "low", "windows": "low"}
    assert {name for name, product in found.items() if "declared_contradicted" in product.notes} == {"iis", "windows"}


CLOUDFRONT = [
    ("Via", "1.1 3f38de15abcd0123456789abcdef0123.cloudfront.net (CloudFront)"), ("X-Amz-Cf-Pop", "ICN54-C1"),
    ("X-Amz-Cf-Id", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123==")]


async def test_a_server_behind_a_cdn() -> None:
    def answer(asked: Asked) -> bytes:
        return reply(404, TOMCAT_404, CLOUDFRONT, phrase="Not Found")

    host, _, _ = await survey(answer, (200, [*CLOUDFRONT, ("Set-Cookie", f"JSESSIONID={'A1' * 16}; Path=/; HttpOnly")], ""),
                              groups=["notfound", "range"])
    found = products(host)
    assert found[("edge", "cloudfront")] in {"high", "confirmed"} and found[("origin", "tomcat")] in {"high", "confirmed"}
    assert "origin_hidden" not in host.notes


async def test_nothing_but_the_cdn_is_visible() -> None:
    page = "<html><body>Our own page for missing things.</body></html>"
    host, _, _ = await survey(
        lambda asked: reply(404, page, CLOUDFRONT, phrase="Not Found"), (200, CLOUDFRONT, ""),
        groups=["notfound", "range", "rawhttp"])
    # The order of the headers is the one nginx writes, but it is the CDN that wrote them.
    assert any(entry.signature_id == "http.order.nginx" for entry in host.evidence)
    assert {layer for layer, _ in products(host)} == {"edge", "service"} and "origin_hidden" in host.notes


async def test_a_block_page_ends_the_questions() -> None:
    blocked = reply(403, "<html><head><title>Just a moment...</title></head></html>", [
        ("Server", "cloudflare"), ("CF-RAY", "8a1b2c3d4e5f6071-ICN"), ("cf-mitigated", "challenge")], phrase="Forbidden")
    host, lab, server = await survey(lambda asked: blocked, groups=EVERYTHING, file=None)
    assert len(server.asked) == 1 and products(host)[("edge", "cloudflare")] in {"high", "confirmed"}
    assert {layer for layer, _ in products(host)} == {"edge"} and "origin_hidden" in host.notes
    assert {row[1:] for row in lab.rows(server.origin).values()} == {("stopped", "blocked_by_edge")}
    assert lab.report().reason_code == "blocked_by_edge"


async def test_two_servers_in_a_row() -> None:
    front = Nginx([("Server", "nginx")])

    def answer(asked: Asked) -> bytes | None:
        if asked.line.endswith("HTTP/9.9") or "host" not in asked.headers:
            return front(asked)
        if asked.method == "FOO":
            return reply(501, apache_page("501 Not Implemented", "FOO not supported for current URL."), [
                ("Server", "nginx"), ("Allow", "GET,POST,OPTIONS,HEAD")], phrase="Not Implemented")
        return reply(404, apache_page("404 Not Found", "The requested URL was not found on this server."), [
            ("Server", "nginx")], phrase="Not Found")

    host, _, _ = await survey(answer, (200, [("Server", "nginx")], ""), file=APACHE_ETAG,
                              groups=["notfound", "range", "methods", "rawhttp"])
    found = products(host)
    assert found[("front", "nginx")] in {"high", "confirmed"} and found[("origin", "apache-httpd")] in {"high", "confirmed"}
    assert len(found) == 2 and not any("declared_contradicted" in product.notes for product in host.products)


async def test_an_application_behind_a_login() -> None:
    login = ('<html><head><title>Sign in · GitLab</title><meta content="GitLab" property="og:site_name">'
             '<link rel="stylesheet" href="/assets/application-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.css">'
             "</head><body></body></html>")

    def answer(asked: Asked) -> bytes:
        assert not {"cookie", "authorization"} & set(asked.headers)
        return reply(302, "", [("Location", "/users/sign_in")], phrase="Found")

    host, _, _ = await survey(answer, (200, [("Set-Cookie", f"_gitlab_session={'0f' * 16}; path=/; HttpOnly")], login),
                              file=None, groups=["icon", "notfound", "confirm"])
    assert products(host)[("app", "gitlab")] in {"medium", "high", "confirmed"}


async def test_a_page_for_every_path() -> None:
    page = '<html><head><title>Shop</title></head><body><div id="root"></div><script src="/app.js"></script></body></html>'
    host, _, _ = await survey(Nginx(spa=page), (200, (), page), file=NGINX_ETAG,
                              groups=["notfound", "range", "methods", "rawhttp"])
    assert "soft_404" in host.notes and products(host)[("front", "nginx")] in {"high", "confirmed"}
    assert not any(entry.probe == "notfound" and entry.supports for entry in host.evidence)


async def test_a_server_that_speaks_http2_alone() -> None:
    """Whatever is written in HTTP/1.1 is refused; the greeting still names the family."""
    class Frames(FakeServer):
        async def _read(self, reader: Any) -> bytes:
            return await reader.read(65536)

    settings = h2_frame(4, 0, bytes.fromhex("000300000080" "000400010000" "000500ffffff"))
    greeting = settings + h2_frame(8, 0, (2147418112).to_bytes(4, "big"))
    server: FakeServer
    async with Frames(lambda asked: greeting if asked.raw.startswith(b"PRI ") else None,
                      context=server_context(make_certificate(), "h2")) as server:
        lab = Lab(["notfound", "tls", "methods", "rawhttp", "h2"])
        await lab.collect(f"{server.origin}/")
        host = (await lab.run()).hosts[0]
    # A server that hangs up on such a request has said something, but nothing that names it.
    assert not any(entry.probe == "rawhttp" for entry in host.evidence)
    assert products(host) == {("front", "nginx"): "low"} and host.tls is not None and host.tls.alpn == "h2"


async def test_own_error_pages_do_not_reach_the_parser() -> None:
    """``error_page 404`` changes one page; the answer to a broken request is still the server's own."""
    server_pages = Nginx()

    def answer(asked: Asked) -> bytes | None:
        if asked.line.endswith("HTTP/1.1") and "host" in asked.headers:
            return reply(404, "<html><body>Nothing here.</body></html>", phrase="Not Found")
        return server_pages(asked)

    host, _, _ = await survey(answer, file=None, groups=["notfound", "methods", "rawhttp"])
    assert products(host) == {("front", "nginx"): "medium"}  # one family of evidence, however many pages


async def test_a_shared_host_is_not_its_neighbours() -> None:
    names = ("localhost", *(f"customer{number}.example.org" for number in range(80)))
    context = server_context(make_certificate(names, "Hosting CA"), "http/1.1")
    host, lab, server = await survey(
        lambda asked: reply(400, apache_page("400 Bad Request", "Your browser sent a request that this server could not "
                                             "understand.<br />"), phrase="Bad Request"),
        (200, [("Server", "Apache")], ""), file=None, context=context, groups=["icon", "notfound", "tls", "rawhttp"])
    assert host.tls is not None and host.tls.san_count == 81
    assert {asked.headers.get("host") for asked in server.asked} <= {f"localhost:{server.port}", None}
    assert {host.host for host in lab.report().hosts} == {"localhost"}  # no neighbour is contacted or reported
    assert products(host) == {("front", "apache-httpd"): "high"}
    # The certificate is not trusted, so ordinary requests cannot reach the host. It did not refuse them.
    assert {name: row[1:] for name, row in lab.rows(server.origin).items()} == {
        "icon": ("failed", None), "notfound": ("skipped", None), "tls": ("completed", None), "rawhttp": ("completed", None)}


# --- the order of the layers ----------------------------------------------------------------------


async def _layers(headers: Headers, status: int = 200, body: str = "") -> dict[tuple[str, str], str]:
    lab = Lab([])
    await lab.collect("https://localhost/", status, [("Content-Type", "text/html"), *headers], body)
    return products(lab.report().hosts[0])


async def test_a_cdn_before_a_balancer_and_a_cache() -> None:
    found = await _layers([
        ("Via", "1.1 varnish (Varnish/6.0), 1.1 3f38de15abcd0123456789abcdef0123.cloudfront.net (CloudFront)"),
        ("Set-Cookie", f"AWSALB={'Ab1+' * 32}; Expires=Fri, 12 Jul 2024 10:00:00 GMT; Path=/")])
    assert {layer: {product for at, product in found if at == layer} for layer in ("edge", "front")} == {
        "edge": {"cloudfront"}, "front": {"aws-alb", "varnish"}}  # which of the two is first is not known


async def test_names_of_three_cdns_do_not_make_a_chain() -> None:
    found = await _layers([
        ("Server", "cloudflare"), ("CF-RAY", "8a1b2c3d4e5f6071-ICN"), ("X-Served-By", "cache-iad-kiad7000025-IAD"),
        ("X-Azure-Ref", "20240705T100000Z-15dbbd6b9b8abcdefghijk0000000000000000000abcd")])
    assert {product for layer, product in found if layer == "edge"} == {"cloudflare"}
    assert {product for layer, product in found if layer == "front"} == {"azure-front-door", "fastly"}


async def test_a_filter_before_a_server_before_java() -> None:
    lab = Lab([])
    await lab.collect("https://localhost/", 200, [
        ("Server", "nginx"), ("Set-Cookie", f"JSESSIONID={'A1' * 16}; Path=/; HttpOnly")])
    await lab.collect("https://localhost/x", 403, (), (
        "<html><head><title>Request Rejected</title></head><body>The requested URL was rejected. Please consult with your "
        "administrator.<br><br>Your support ID is: 1234567890123456789<br><br><a href='javascript:history.back();'>[Go Back]"
        "</a></body></html>"), phrase="Forbidden")
    found = products(lab.report().hosts[0])
    assert list(found) == [("front", "f5-waf"), ("front", "nginx"), ("app", "java")]


async def test_a_proxy_is_no_filter() -> None:
    lab = Lab([])
    await lab.collect("https://localhost/", 200, [("Server", "envoy"), ("X-Envoy-Upstream-Service-Time", "12")])
    host = lab.report().hosts[0]
    assert {product for _, product in products(host)} == {"envoy"} and "unknown_waf" not in host.notes
    assert not any("waf" in category for product in host.products for category in product.categories)
