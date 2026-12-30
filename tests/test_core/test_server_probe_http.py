"""The bytes every HTTP probe group sends, and what each kind of answer becomes."""

from __future__ import annotations

import base64
import itertools
import json
import random
import re
import struct
import zlib
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote

import pytest

from bundleInspector.core.security import is_session_ending_target
from bundleInspector.core.server_info.catalog import CONFIRMATIONS, load_catalog
from bundleInspector.core.server_info.icons import icon_value
from bundleInspector.core.server_info.probes import graphql_engine, waf_test
from bundleInspector.core.server_info.probes.raw_http import allow_form, reply_shape
from bundleInspector.core.server_info.probes.transport import (
    dechunk,
    parse_raw_reply,
    reply_wait,
)
from bundleInspector.core.server_info.probes.waf_test import (
    Outcome,
    pair_differs,
    waf_next,
    waf_values,
)
from tests.fixtures.probe_server import Asked, FakeServer, Lab, no_waiting, products, reply

AGENT = "Mozilla/5.0 (probe test)"
RANDOM_PATH = re.compile(r"/[0-9a-f]{16}$")
NGINX_PAGE = (
    "<html>\r\n<head><title>{0}</title></head>\r\n<body>\r\n<center><h1>{0}</h1></center>\r\n<hr><center>nginx</center>\r\n"
    "</body>\r\n</html>\r\n")


@pytest.fixture(autouse=True)
def _fast(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)


def missing(body: str = "<p>missing</p>", **more: Any) -> bytes:
    return reply(404, body, phrase="Not Found", **more)


# --- icon -----------------------------------------------------------------------------------------


def png(shade: int = 7) -> bytes:
    def chunk(name: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))

    header = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
    rows = b"".join(b"\0" + bytes((shade, 2, 3)) * 2 for _ in range(2))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


async def test_the_declared_icons_are_fetched_and_a_redirect_followed() -> None:
    def answer(asked: Asked) -> bytes:
        if asked.path == "/a.png":
            return reply(302, headers=[("Location", "/b.png#x")], phrase="Found")
        return reply(200, png(), kind="image/png")

    async with FakeServer(answer) as server:
        lab = Lab(["icon"])
        await lab.collect(f"{server.origin}/", body='<link rel="icon" href="/a.png"><link rel="apple-touch-icon" href="/c.png">')
        await lab.run()
        assert [asked.line for asked in server.asked] == [
            "GET /a.png HTTP/1.1", "GET /b.png HTTP/1.1", "GET /c.png HTTP/1.1"]
        assert server.asked[0].headers == {
            "host": server.origin[7:], "accept": "image/*,*/*;q=0.8", "accept-encoding": "identity",
            "connection": "keep-alive", "user-agent": AGENT, "accept-language": "en"}
        assert lab.probe_values(server.origin) == {"icon_hash": icon_value(png())}
        assert lab.rows(server.origin) == {"icon": (3, "completed", None)}


async def test_a_page_in_place_of_an_icon_is_no_icon() -> None:
    async with FakeServer(lambda asked: reply(200, "<html>app</html>")) as server:
        lab = Lab(["icon"])
        await lab.collect(f"{server.origin}/", body="<html>app</html>")
        await lab.run()
        assert server.lines == ["GET /favicon.ico HTTP/1.1"] and not lab.probe_values(server.origin)


async def test_a_page_with_its_icon_inside_is_not_asked_for_another() -> None:
    inside = "data:image/png;base64," + base64.b64encode(png()).decode()
    async with FakeServer(missing) as server:
        lab = Lab(["icon"])
        await lab.collect(f"{server.origin}/", body=f'<link rel="icon" href="{inside}">')
        await lab.run()
        assert not server.asked and lab.rows(server.origin) == {"icon": (0, "skipped", None)}


# --- a path that does not exist -------------------------------------------------------------------


async def test_an_unknown_path_is_asked_for_as_page_and_as_json() -> None:
    def answer(asked: Asked) -> bytes:
        if "json" in asked.headers["accept"]:
            return missing('{"timestamp":"2024-07-05T10:00:00.000+00:00","status":404,"error":"Not Found","path":"/x"}',
                           kind="application/json")
        return missing("<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error, "
                       "so you are seeing this as a fallback.</p></body></html>")

    async with FakeServer(answer) as server:
        lab = Lab(["notfound"])
        await lab.collect(f"{server.origin}/")
        report = await lab.run()
        assert [asked.headers["accept"] for asked in server.asked] == ["text/html", "application/json"]
        assert all(asked.method == "GET" and RANDOM_PATH.fullmatch(asked.target) for asked in server.asked)
        assert len({asked.target for asked in server.asked}) == 1
        assert "spring-boot" in {product for _, product in products(report.hosts[0])}


async def test_the_page_of_the_web_server_ends_the_question() -> None:
    async with FakeServer(lambda asked: missing(NGINX_PAGE.format("404 Not Found"))) as server:
        lab = Lab(["notfound"])
        await lab.collect(f"{server.origin}/")
        report = await lab.run()
        assert len(server.asked) == 1 and ("front", "nginx") in products(report.hosts[0])


async def test_what_is_already_known_is_not_asked_again() -> None:
    async with FakeServer(missing) as server:
        lab = Lab(["notfound"])
        await lab.collect(f"{server.origin}/old.js", 404, body="<p>gone</p>", phrase="Not Found")
        await lab.run()
        assert [asked.headers["accept"] for asked in server.asked] == ["application/json"]


async def test_a_site_that_answers_everything_with_its_page_has_no_404_to_read() -> None:
    page = '<html><head><title>App</title></head><body><div id="root"></div></body></html>'
    async with FakeServer(lambda asked: reply(200, page)) as server:
        lab = Lab(["notfound"])
        await lab.collect(f"{server.origin}/", body=page)
        report = await lab.run()
        assert len(server.asked) == 2 and "soft_404" in report.hosts[0].notes


# --- ranges ---------------------------------------------------------------------------------------

FILE = "x" * 4096


@pytest.mark.parametrize("boundary, headers, product", [
    ("00000000000000000042", [], ("front", "nginx")),
    ("5f2d1c0a9b8e7d6c", [], ("front", "apache-httpd")),
    ("THIS_STRING_SEPARATES", [], None),
    ("00000000000000000042", [("X-Cache", "HIT"), ("Age", "10")], ("edge", "nginx")),
])
async def test_the_separator_of_two_ranges_names_the_server(
    boundary: str, headers: list[tuple[str, str]], product: tuple[str, str] | None,
) -> None:
    def answer(asked: Asked) -> bytes:
        return reply(206, f"--{boundary}\r\n", headers, kind=f"multipart/byteranges; boundary={boundary}", phrase="Partial")

    async with FakeServer(answer) as server:
        lab = Lab(["range"])
        await lab.collect(f"{server.origin}/app.js", headers=[
            ("Content-Type", "application/javascript"), ("Accept-Ranges", "bytes"), ("Content-Length", "4096")], body=FILE)
        report = await lab.run()
        assert [(asked.line, asked.headers["range"]) for asked in server.asked] == [("GET /app.js HTTP/1.1", "bytes=0-0,199-199")]
        found = products(report.hosts[0])
        assert product in found if product else not found


async def test_without_a_file_there_is_nothing_to_cut() -> None:
    async with FakeServer(missing) as server:
        lab = Lab(["range"])
        await lab.collect(f"{server.origin}/")
        await lab.run()
        assert not server.asked and lab.rows(server.origin)["range"][1] == "skipped"


# --- odd requests ---------------------------------------------------------------------------------


async def test_the_exact_bytes_of_odd_requests() -> None:
    async with FakeServer(lambda asked: reply(400, "bad", phrase="Bad Request")) as server:
        lab = Lab(["methods", "rawhttp"])
        await lab.collect(f"{server.origin}/")
        await lab.run()
        host = server.origin[7:].encode()
        tail = f"User-Agent: {AGENT}\r\nConnection: close\r\n\r\n".encode()
        raw = [asked.raw for asked in server.asked]
        paths = [asked.path.encode() for asked in server.asked]
        assert raw == [
            b"OPTIONS " + paths[0] + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + tail,
            b"FOO " + paths[1] + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + tail,
            b"GET " + paths[2] + b" HTTP/9.9\r\nHost: " + host + b"\r\n" + tail,
            b"GET " + paths[3] + b" HTTP/1.2\r\nHost: " + host + b"\r\n" + tail,
            b"GET " + paths[4] + b" HTTP/1.1\r\n" + tail,
            b"GET " + paths[5] + b"?p=" + b"a" * (8500 - 3 - 17) + b" HTTP/1.1\r\nHost: " + host + b"\r\n" + tail,
        ]
        assert len(set(paths)) == 6 and all(RANDOM_PATH.fullmatch(path.decode()) for path in paths)
        assert len({asked.connection for asked in server.asked}) == server.connections == 6


async def test_the_answer_of_a_parser_names_the_server_behind_a_changed_banner() -> None:
    def answer(asked: Asked) -> bytes:
        status = {"HTTP/9.9": "505 HTTP Version Not Supported"}.get(asked.line.split()[-1], "404 Not Found")
        return reply(int(status[:3]), NGINX_PAGE.format(status), [("Server", "Secret")], phrase=status[4:])

    async with FakeServer(answer) as server:
        lab = Lab(["rawhttp"])
        await lab.collect(f"{server.origin}/", headers=[("Server", "Secret"), ("Content-Type", "text/html")])
        report = await lab.run()
        assert server.lines[0].endswith("HTTP/9.9") and len(server.asked) == 1  # one candidate is left
        assert products(report.hosts[0]) == {("front", "nginx"): "medium"}


async def test_a_known_server_is_not_sent_malformed_requests() -> None:
    async with FakeServer(missing) as server:
        lab = Lab(["methods", "rawhttp"])
        body = NGINX_PAGE.format("404 Not Found")
        await lab.collect(f"{server.origin}/x", 404, [("Server", "nginx/1.24.0"), ("Content-Type", "text/html")], body)
        await lab.collect(f"{server.origin}/app.js", 200, [
            ("Server", "nginx/1.24.0"), ("Content-Type", "application/javascript"), ("Content-Length", "5"),
            ("Last-Modified", "Mon, 01 Jul 2024 10:34:56 GMT"), ("ETag", f'"{1719830096:x}-5"')], "hello")
        await lab.run()
        assert not server.asked
        assert lab.rows(server.origin) == {"methods": (0, "skipped", None), "rawhttp": (0, "skipped", None)}


@pytest.mark.parametrize("raw, end, shape", [
    (b"", "timeout", "no-reply:timeout"), (b"", "eof", "no-reply:eof"), (b"400 Bad Request", "eof", "no-status-line"),
    (b"HTTP/1.1 505 HTTP Version Not Supported\r\n\r\n" + NGINX_PAGE.format("505").encode(), "eof", "505-center:nginx"),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n<html><hr><center>cloudflare</center></html>", "eof", "400-center:cloudflare"),
    (b"HTTP/1.1 505 HTTP Version Not Supported: unsupported protocol version\r\nConnection: close\r\n\r\nx", "eof", "505-go-text"),
    (b"HTTP/1.1 400 Bad Request: missing required Host header\r\n\r\nx", "eof", "400-go-text"),
    (b"HTTP/1.1 400 \r\n\r\n<html><title>HTTP Status 400 \xe2</title>", "eof", "400-tomcat-page-no-phrase"),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n<h1>400 Bad request</h1>\nYour browser sent an invalid request.\n", "eof", "400-haproxy-page"),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n<p>Your browser sent a request that this server could not understand.<br />", "eof", "400-apache-page"),
    (b"HTTP/1.1 505 HTTP Version Not Supported\r\n\r\n<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\"\"http://www.w3.org/TR/html4/strict.dtd\">", "eof", "505-httpsys-page"),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n<title> 400 Bad Request\r\n</title>", "eof", "400-litespeed-page"),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n<!DOCTYPE html>\n<html lang=\"en\">\n <head>\n  <meta charset=\"UTF-8\" />\n  <title>400 Bad Request</title>", "eof", "400-lighttpd-page"),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n<h2>HTTP ERROR 400 Bad</h2>", "eof", "400-jetty-page"),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n<html><body><h1><p>Bad Request</p></h1>", "eof", "400-gunicorn-page"),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n<hr/>Powered by Tengine", "eof", "400-tengine-page"),
    (b"HTTP/1.1 505 HTTP Version Not Supported\r\nDate: x\r\nContent-Length: 0\r\n\r\n", "complete", "505-empty:content-length,date"),
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", "eof", "400-bare"), (b"HTTP/1.1 426 Upgrade Required\r\n\r\nx", "eof", "426-other"),
])
def test_the_shape_of_an_answer(raw: bytes, end: str, shape: str) -> None:
    assert reply_shape(parse_raw_reply(raw, end)) == shape


def test_no_bytes_break_the_reader() -> None:
    chance = random.Random(7)
    whole = b"HTTP/1.1 505 No\r\nTransfer-Encoding: chunked\r\nA: b\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    for _ in range(3000):
        broken = bytearray(whole[:chance.randrange(len(whole) + 1)])
        for _ in range(chance.randrange(4)):
            if broken:
                broken[chance.randrange(len(broken))] = chance.randrange(256)
        found = parse_raw_reply(bytes(broken), "eof")
        assert isinstance(reply_shape(found), str) and reply_wait(bytes(broken)) in (None, 0)


@pytest.mark.parametrize("raw, done", [
    (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhell", False), (b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", True),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", False),
    (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", True),
    (b"HTTP/1.1 200 OK\r\n\r\nuntil the end", False), (b"HTTP/1.1 200", False),
])
def test_when_an_answer_is_complete(raw: bytes, done: bool) -> None:
    assert reply_wait(raw) == (0 if done else None)


def test_chunks_are_joined() -> None:
    assert dechunk(b"5\r\nhello\r\n3;x=y\r\n wo\r\n0\r\n\r\n") == b"hello wo"
    assert dechunk(b"FFFFFFFFFF\r\nx") == dechunk(b"") == b""


@pytest.mark.parametrize("value, form", [
    (None, "absent"), ("GET,HEAD,OPTIONS", "no-space"), ("GET, HEAD", "comma-space"), ("GET", "no-space")])
def test_how_methods_are_listed(value: str | None, form: str) -> None:
    assert allow_form(value) == form


# --- confirming -----------------------------------------------------------------------------------


def test_confirmations_are_harmless_and_known_to_the_catalogue() -> None:
    catalog = load_catalog()
    banned = re.compile(r"(?i)install|setup|reset|delete|drop|admin/|login|heapdump|shutdown|\.env|\.git")
    for item in CONFIRMATIONS:
        assert item.product in catalog.products and item.source.startswith("https://")
        assert item.path == "<random>" or (item.path.startswith("/") and not banned.search(item.path)), item
        assert not is_session_ending_target(f"https://a.example{item.path}")
        assert not {name.lower() for name, _ in item.headers} & {"cookie", "authorization"}
    assert len({item.id for item in CONFIRMATIONS}) == len(CONFIRMATIONS)


async def test_without_a_candidate_nothing_is_confirmed() -> None:
    async with FakeServer(missing) as server:
        lab = Lab(["confirm"])
        await lab.collect(f"{server.origin}/")
        await lab.run()
        assert not server.asked and lab.rows(server.origin) == {"confirm": (0, "skipped", None)}


async def test_the_links_of_a_confirmation_are_not_followed() -> None:
    """A Spring application lists its actuators; the list is the proof, and nothing in it is opened."""
    item = next(item for item in CONFIRMATIONS if item.path == "/actuator")

    def answer(asked: Asked) -> bytes:
        if asked.path == "/actuator":
            return reply(200, json.dumps({"_links": {"self": {"href": "/actuator"}, "env": {"href": "/actuator/env"}}}),
                         kind="application/vnd.spring-boot.actuator.v3+json")
        return missing()

    async with FakeServer(answer) as server:
        lab = Lab(["confirm"])
        await lab.collect(f"{server.origin}/x", 404, body=(
            "<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error, so you are "
            "seeing this as a fallback.</p></body></html>"))
        report = await lab.run()
        assert item.product == "spring-boot" and "/actuator" in [asked.path for asked in server.asked]
        assert "/actuator/env" not in [asked.path for asked in server.asked]
        assert ("app", "spring-boot") in products(report.hosts[0])


# --- the comparison -------------------------------------------------------------------------------


def _paths(differ: float) -> tuple[float, float]:
    """Probability of "filtering" and of ending after four pairs, over all runs of the test."""
    filtering = four = 0.0
    for size in (2, 4):
        for pairs in itertools.product((True, False), repeat=size):
            if any(waf_next(pairs[:cut]) != "more" for cut in range(size)):
                continue
            if waf_next(pairs) == "more":
                continue
            chance = 1.0
            for value in pairs:
                chance *= differ if value else 1 - differ
            filtering += chance if waf_next(pairs) == "filtering" else 0
            four += chance if size == 4 else 0
    return filtering, four


def test_the_error_rates_of_the_comparison() -> None:
    wrong, _ = _paths(0.05)  # no filter: one pair in twenty differs by chance
    right, _ = _paths(0.90)
    assert wrong == pytest.approx(0.05 ** 2 + 2 * 0.05 * 0.95 * 0.05 ** 2, abs=1e-9)
    assert wrong < 0.003 and right > 0.95
    assert {waf_next(pairs) for size in (2, 4) for pairs in itertools.product((True, False), repeat=size)} == {
        "more", "filtering", "none", "undecided"}
    assert waf_next([True, False, True]) == "more" and waf_next([True, False, True, True]) == "filtering"
    assert waf_next([True, False, True, False]) == "undecided"


def test_the_texts_do_nothing_wherever_they_arrive() -> None:
    values = waf_values(random.Random(1))
    trigger = unquote(values["trigger"])
    assert re.fullmatch(r"(?:\.\./){4}etc/passwd\.[a-z0-9]{8}<script>/\*[a-z0-9]{8}\*/</script>", trigger)  # no such file
    assert not re.search(r"(?i)sleep|benchmark|waitfor|insert|update|delete|drop|union|select|exec|curl|wget", trigger)
    assert len(values["length_control"]) == len(values["trigger"]) and values["length_control"].isalnum()
    assert not re.search(r"(?i)script|passwd|etc/|\.\./", unquote(values["character_control"]))
    signs = lambda text: {char for char in text if not char.isalnum()}  # noqa: E731
    assert signs(unquote(values["character_control"])) >= signs(trigger) - {"-"}


def _site(filtered: Callable[[str], bytes | None] | None = None, **more: Any) -> Callable[[Asked], bytes | None]:
    def answer(asked: Asked) -> bytes | None:
        if filtered is not None:
            text = unquote(asked.target)
            if "/etc/passwd" in text or "<script>" in text:
                return filtered(text)
        return missing(f"<html><body>The page {asked.target} was not found. Try the search or go to the start page.</body></html>",
                       **more)

    return answer


FORBIDDEN = reply(403, "<html><body>Request rejected.</body></html>", phrase="Forbidden")


async def _compare(answer: Any, budget: int = 40) -> tuple[Lab, FakeServer, Any]:
    async with FakeServer(answer) as server:
        lab = Lab(["waf"], changes={"max_requests_per_origin": budget})
        await lab.collect(f"{server.origin}/")
        report = await lab.run()
        return lab, server, report


async def test_a_filter_without_a_name() -> None:
    lab, server, report = await _compare(_site(lambda text: FORBIDDEN, headers=[("X-Powered-By", "Express")]))
    host = report.hosts[0]
    assert len(server.asked) == 9 and lab.rows(server.origin) == {"waf": (9, "completed", None)}
    assert lab.probe_values(server.origin) == {"waf": "words;layer=front"}  # the application's mark is missing
    assert "unknown_waf" in host.notes and all("waf" not in product for _, product in products(host))
    entry = next(entry for entry in host.evidence if entry.field == "waf")
    assert (entry.signature_id, entry.family, entry.source, entry.status, entry.supports) == (
        "edge.behaviour.differential", "waf_behaviour", "active", 403, [])
    text = report.model_dump_json()
    assert "passwd" not in text and "script%" not in text
    paths = {asked.path for asked in server.asked}
    assert len(paths) == 1 and RANDOM_PATH.fullmatch(paths.pop())
    assert [asked.headers["accept"] for asked in server.asked] == ["*/*"] * 9


async def test_an_ordinary_site_shows_no_reaction_and_nothing_claims_that_there_is_no_filter() -> None:
    lab, server, report = await _compare(_site())
    assert len(server.asked) == 7 and lab.probe_values(server.origin) == {"waf": "same"}
    assert not report.hosts[0].notes and "no waf" not in report.model_dump_json().lower()


async def test_a_filter_of_characters_is_no_filter_of_attacks() -> None:
    def answer(asked: Asked) -> bytes:
        return FORBIDDEN if "<" in unquote(asked.target) else missing()

    lab, server, report = await _compare(answer)
    assert lab.probe_values(server.origin) == {"waf": "characters;layer=unknown"}
    assert "unknown_waf" not in report.hosts[0].notes


async def test_with_too_little_left_the_words_are_not_told_apart() -> None:
    lab, server, report = await _compare(_site(lambda text: FORBIDDEN), budget=9)
    assert len(server.asked) == 9 and lab.probe_values(server.origin) == {"waf": "words;layer=unknown"}
    lab, server, _ = await _compare(_site(lambda text: FORBIDDEN), budget=8)
    assert not server.asked and lab.rows(server.origin) == {"waf": (0, "skipped", "probe_budget")}


async def test_a_site_that_is_never_the_same_cannot_be_compared() -> None:
    words = itertools.count()

    def answer(asked: Asked) -> bytes:
        return missing(" ".join(f"word{next(words)}x" for _ in range(40)))

    lab, server, _ = await _compare(answer)
    assert len(server.asked) == 3 and lab.probe_values(server.origin) == {"waf": "undecided:unstable"}


async def test_answers_of_a_shared_cache_are_not_compared() -> None:
    lab, server, _ = await _compare(_site(lambda text: FORBIDDEN, headers=[("X-Cache", "HIT"), ("Age", "9")]))
    assert lab.probe_values(server.origin) == {"waf": "undecided:cache"} and len(server.asked) == 11


async def test_the_comparison_ends_when_this_client_is_blocked() -> None:
    blocked = False

    def answer(asked: Asked) -> bytes:
        nonlocal blocked
        blocked = blocked or "<script>" in unquote(asked.target)
        return FORBIDDEN if blocked else missing()

    lab, server, report = await _compare(answer)
    assert lab.probe_values(server.origin)["waf"] == "undecided:client-refused"
    assert "client_penalised" in report.hosts[0].notes and lab.rows(server.origin)["waf"][1:] == ("stopped", "blocked_by_edge")
    last = [unquote(asked.target) for asked in server.asked]
    assert sum("<script>" in text for text in last) <= 2


def test_when_two_answers_differ() -> None:
    def seen(status: int = 200, words: str = "a b c d", **more: Any) -> Outcome:
        return Outcome("response", status, more.pop("location", ""), frozenset(words.split()), **more)

    plain = seen()
    assert pair_differs(seen(403), plain, baseline=1.0) is True
    assert pair_differs(seen(location="/blocked"), plain, baseline=1.0) is True
    assert pair_differs(seen(words="x y z"), plain, baseline=1.0) is True
    assert pair_differs(seen(words="x y z"), plain, baseline=0.8) is False  # the site changes by itself
    assert pair_differs(plain, plain, baseline=1.0) is False
    assert pair_differs(Outcome("closed"), plain, baseline=1.0) is True
    assert pair_differs(Outcome("blocked", 403), plain, baseline=1.0) is True
    assert pair_differs(Outcome("network_error"), plain, baseline=1.0) is None
    assert pair_differs(plain, Outcome("closed"), baseline=1.0) is None
    assert pair_differs(plain, seen(from_cache=True), baseline=1.0) is None


async def test_an_existing_sign_of_a_filter_makes_the_comparison_needless() -> None:
    async with FakeServer(missing) as server:
        lab = Lab(["waf"])
        await lab.collect(f"{server.origin}/", headers=[
            ("Content-Type", "text/html"), ("Server", "cloudflare"), ("CF-RAY", "8f1c2ab34d5e6f70-ICN"),
            ("Set-Cookie", "__cf_bm=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG-1720173600-1.0.1.1-abc; path=/")])
        await lab.run()
        assert not server.asked and lab.rows(server.origin) == {"waf": (0, "skipped", None)}


def test_only_one_of_the_origins_behind_an_edge_is_compared() -> None:
    lab = Lab(["waf"])
    origins = [f"https://{name}.example:443" for name in "abcd"]
    for origin in origins:
        host = lab.state.facts.host(origin)
        assert host is not None
        host.responses["200"] = 1
    assert waf_test.one_per_edge(lab.state, origins) == set(origins)  # nothing says that they are the same


# --- GraphQL --------------------------------------------------------------------------------------


def _engine(answers: dict[str, Any]) -> Callable[[Asked], bytes]:
    def answer(asked: Asked) -> bytes:
        query = json.loads(asked.body)["query"]
        return reply(200, json.dumps(answers.get(query, answers.get("*"))), kind="application/json")

    return answer


async def _ask_graphql(answers: dict[str, Any], method: str = "POST", path: str = "/graphql") -> tuple[Lab, FakeServer, Any]:
    async with FakeServer(_engine(answers)) as server:
        lab = Lab(["graphql"])
        await lab.collect(f"{server.origin}/")
        lab.requests = {(method, f"{server.origin}{path}?x=1"), ("GET", f"{server.origin}/other"), ("GET", "https://else.example/graphql")}
        return lab, server, await lab.run()


async def test_the_first_certain_answer_ends_the_questions() -> None:
    text = "Directive \"@skip\" may not be used on QUERY."
    lab, server, report = await _ask_graphql({"*": {"errors": [{"message": text, "extensions": {
        "code": "GRAPHQL_VALIDATION_FAILED"}}]}})
    assert server.asked[0].line == "POST /graphql HTTP/1.1"
    assert server.asked[0].headers["content-type"] == "application/json"
    assert json.loads(server.asked[0].body) == {"query": "query{__typename}"}
    assert 1 <= len(server.asked) <= 5
    assert not any("__schema" in asked.body.decode() or "mutation" in asked.body.decode() for asked in server.asked)


@pytest.mark.parametrize("path", ["/api/users", "/graphqlx", "/graphql/logout"])
async def test_only_an_observed_endpoint_is_asked(path: str) -> None:
    lab, server, _ = await _ask_graphql({"*": {}}, path=path)
    assert not server.asked and lab.rows(server.origin) == {"graphql": (0, "skipped", None)}


@pytest.mark.parametrize("text, values", [
    ("not json", None), ("[]", None), ('{"ok":true}', None), ("[" * 5000, None),
    ('{"data":{"__typename":"query_root"}}', ["Q1 data.__typename query_root", "Q1 data"]),
    ('{"errors":[{"message":"m","extensions":{"code":"C"}},{"message":4},"x"]}', ["Q1 errors.message m", "Q1 errors.extensions.code C"]),
    ('{"syntaxError":"Unexpected"}', ["Q1 syntaxError Unexpected"]),
    ('{"data":null,"extensions":{"b":1,"a":2,"c":3}}', ["Q1 data", "Q1 extensions a", "Q1 extensions b"]),
])
def test_what_a_graphql_answer_says(text: str, values: list[str] | None) -> None:
    assert graphql_engine.answer_values("Q1", text) == values


def test_every_graphql_rule_of_the_catalogue_can_be_reached() -> None:
    names = {name for name, _ in graphql_engine.QUESTIONS}
    rules = [signature for signature in load_catalog().signatures.values() if signature.field == "graphql"]
    assert rules
    for signature in rules:
        assert re.search(r"Q[1-5]", json.dumps([str(part) for part in signature.matcher.walk()])), signature.id
    assert names == {"Q1", "Q2", "Q3", "Q4", "Q5"}
