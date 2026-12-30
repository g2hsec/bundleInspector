"""What the observer keeps of a response, and which products follow from it."""

from __future__ import annotations

import asyncio
import base64
import itertools
import json
import logging
import random
import re
import socket
import ssl
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
import pytest

from bundleInspector.core.safe_http import build_pinned_transport
from bundleInspector.core.server_info.catalog import load_catalog
from bundleInspector.core.server_info.facts import (
    MAX_FACTS_PER_HOST,
    MAX_FACTS_TOTAL,
    MAX_SERVER_HOSTS,
    FactStore,
    ServerFact,
    clean_text,
    sample_url,
)
from bundleInspector.core.server_info.matching import evidence_of
from bundleInspector.core.server_info.observer import response_hooks
from bundleInspector.core.server_info.report import build_server_info, merge_server_info
from bundleInspector.storage.models import ServerInfoReport
from tests.fixtures.server_info import (
    MODIFIED,
    MODIFIED_AT,
    NGINX_404,
    NOW,
    SITE,
    TOMCAT_404,
    levels,
    new_state,
    observe,
    observer_for,
    page,
    products,
    report_of,
)

SEALED = base64.b64encode(json.dumps({"iv": "ABCDEFGHIJKLMNOP", "value": "AAAA", "mac": "0" * 64, "tag": ""}).encode()).decode()
CASES: dict[str, tuple[list[tuple[Any, ...]], dict[str, str]]] = {
    "nginx": ([
        (404, [("Server", "nginx/1.24.0"), ("Date", NOW), ("Content-Type", "text/html"),
               ("Content-Length", str(len(NGINX_404))), ("Connection", "keep-alive")], NGINX_404),
        (200, [("Server", "nginx/1.24.0"), ("Date", NOW), ("Content-Type", "text/html"), ("Content-Length", "5"),
               ("Last-Modified", MODIFIED), ("Connection", "keep-alive"), ("ETag", f'"{MODIFIED_AT:x}-5"'),
               ("Accept-Ranges", "bytes")], "hello"),
    ], {"front/nginx": "confirmed"}),
    "nginx without its banner": ([page(405, NGINX_404.replace("404 Not Found", "405 Not Allowed").replace("/1.24.0", ""))],
                                 {"front/nginx": "medium"}),
    "Apache with PHP": ([
        (404, [("Date", NOW), ("Server", "Apache/2.4.57 (Debian)"), ("Content-Type", "text/html; charset=iso-8859-1")],
         '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>404 Not Found</title>\n</head><body>\n'
         "<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n<hr>\n<address>"
         "Apache/2.4.57 (Debian) Server at app.example.com Port 443</address>\n</body></html>\n"),
        page(200, "<html></html>", Server="Apache/2.4.57 (Debian)", X_Powered_By="PHP/8.1.27",
             Set_Cookie="PHPSESSID=0123456789abcdef0123456789; path=/"),
    ], {"front/apache-httpd": "confirmed", "app/php": "high"}),
    "Tomcat behind Cloudflare": ([
        page(404, TOMCAT_404, "text/html;charset=utf-8", Server="cloudflare", CF_RAY="8f1c2ab34d5e6f70-ICN",
             CF_Cache_Status="DYNAMIC", Set_Cookie="JSESSIONID=0123456789ABCDEF0123456789ABCDEF; Path=/"),
    ], {"edge/cloudflare": "high", "origin/tomcat": "confirmed"}),
    "Express": ([
        page(404, '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<title>Error</title>\n</head>\n'
             "<body>\n<pre>Cannot GET /p0</pre>\n</body>\n</html>\n", "text/html; charset=utf-8", X_Powered_By="Express",
             Content_Security_Policy="default-src 'none'", X_Content_Type_Options="nosniff"),
    ], {"app/express": "confirmed"}),
    "Laravel": ([
        (200, [("Server", "nginx"), ("Content-Type", "text/html"), ("Set-Cookie", f"XSRF-TOKEN={SEALED}; path=/"),
               ("Set-Cookie", f"laravel_session={SEALED}; path=/")], "<html></html>"),
    ], {"front/nginx": "medium", "app/laravel": "high"}),
    "WordPress": ([
        page(200, '<html><head><meta name="generator" content="WordPress 6.5.2" /><link rel="stylesheet" '
             'href="/wp-content/themes/x/style.css"></head></html>', X_Powered_By="PHP/8.2.1",
             Link=f'<{SITE}/wp-json/>; rel="https://api.w.org/"'),
    ], {"app/wordpress": "high", "app/php": "high"}),
}


@pytest.mark.parametrize("name", CASES)
def test_realistic_servers(name: str) -> None:
    answers, expected = CASES[name]
    found = levels(answers)
    assert {product: found.get(product) for product in expected} == expected
    # The other products of an exclusive slot stay out.
    slots = {(product.split("/")[0], load_catalog().products[product.split("/")[1]].slot) for product in expected}
    for product in set(found) - set(expected):
        layer, identifier = product.split("/")
        slot = load_catalog().products[identifier].slot
        assert slot not in {"cdn", "web_server", "app_server"} or (layer, slot) not in slots, found


def test_versions_reach_the_report() -> None:
    nginx = products(report_of(CASES["nginx"][0]))["front/nginx"]
    assert (nginx.version.text, nginx.version.basis) == ("1.24.0", "declared")
    apache = products(report_of(CASES["Apache with PHP"][0]))
    assert apache["app/php"].version.text == "8.1.27"


def test_a_document_that_names_products_proves_nothing() -> None:
    names = ("nginx", "Apache Tomcat/9.0.80", "WordPress", "Cloudflare", "Whitelabel Error Page", "Express",
             "Incapsula incident ID", "Attention Required! | Cloudflare", "AkamaiGHost", "Varnish cache server",
             "HTTP Error 404.0 - Not Found", "phpMyAdmin", "GitLab", "Jenkins", "Grafana", "Drupal", "Joomla!",
             "Powered by Jetty://", "openresty", "404 page not found")
    for name in names:
        body = f"<html><head><title>How to run {name}</title></head><body><p>{name}</p><pre>{name}</pre>" + "x" * 9000
        host = report_of([page(200, body + "</body></html>")]).hosts[0]
        assert not host.products and not [entry for entry in host.evidence if entry.supports], name


def test_an_error_page_sent_as_a_normal_page_proves_nothing() -> None:
    assert levels([page(200, NGINX_404), page(200, TOMCAT_404)]) == {}


def test_order_of_the_responses_does_not_matter() -> None:
    answers = [answer for case, _ in CASES.values() for answer in case]
    urls = [f"{SITE}/q{number}" for number in range(len(answers))]
    pairs = list(zip(answers, urls, strict=True))
    dumps = set()
    for seed in range(6):
        random.Random(seed).shuffle(pairs)
        dumps.add(report_of([a for a, _ in pairs], urls=[u for _, u in pairs]).model_dump_json())
    assert len(dumps) == 1


# --- scope, secrets, hostile values --------------------------------------------------------------


def test_only_the_scanned_sites_are_described() -> None:
    state = new_state()
    observer = observer_for(state)
    seen = []

    async def run() -> None:
        transport = httpx.MockTransport(lambda request: httpx.Response(200, headers={"Server": "nginx"}))
        async with httpx.AsyncClient(transport=transport, **response_hooks(observer, "static")) as client:
            for url in (f"{SITE}/", "https://cdn.other.example/lib.js"):
                seen.append((await client.get(url)).status_code)

    asyncio.run(run())
    report = build_server_info(state)
    assert seen == [200, 200] and report is not None
    assert [host.origin for host in report.hosts] == [f"{SITE}:443"]


def test_no_secret_is_kept(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    marker = "MARKERc0ffee77"
    headers = [
        ("Set-Cookie", f"PHPSESSID={marker}; Path=/{marker}; Domain={marker}.example"), ("Set-Cookie", f"unknown={marker}"),
        ("X-Internal-Token", marker), ("Authorization", f"Bearer {marker}"), ("X-Request-Id", marker),
        ("CF-RAY", "8f1c2ab34d5e6f70-ICN"), ("Location", f"/next?token={marker}"), ("ETag", f'"{marker}"'),
        ("Content-Type", "text/html"),
    ]
    body = f"<html><head><title>{marker}</title></head><body><input name='csrf' value='{marker}'>{marker}</body></html>"
    state = observe([(200, headers, body), (404, headers, body)],
                    urls=[f"https://user:{marker}@app.example.com/a?key={marker}#{marker}", f"{SITE}/b"])
    report = build_server_info(state)
    assert report is not None
    host = report.hosts[0]
    assert "x-internal-token" in host.unknown_headers and "x-request-id" not in host.unknown_headers
    assert {"cf-ray", "cookie_name"} <= {entry.field.split(":")[-1] if ":" in entry.field and entry.field.startswith("header")
                                         else entry.field.split(":")[0] for entry in host.evidence}
    # The HTTP library writes the requested addresses to a log of its own.
    own_log = "\n".join(record.getMessage() for record in caplog.records if record.name.startswith("bundleInspector"))
    for text in (json.dumps(state.to_state()), report.model_dump_json(), own_log):
        assert marker.lower() not in text.lower()
        assert "8f1c2ab34d5e6f70" not in text


def test_internal_addresses_are_hidden_and_reported() -> None:
    cookie = page(200, "", Set_Cookie="BIGipServerpool_web=1701187756.20480.0000; path=/")
    via = page(200, "", Via="1.1 10.20.30.40 (squid/5.7)")
    for answer, secrets in ((cookie, ("1701187756", "20480", "pool_web", "172.16")), (via, ("10.20.30.40",))):
        state = observe([answer])
        report = build_server_info(state)
        assert report is not None and report.hosts[0].notes == ["internal_address_exposed"]
        for secret in secrets:
            assert secret not in json.dumps(state.to_state()) + report.model_dump_json()
    found = levels([cookie])
    assert "edge/f5-bigip-ltm" in found or "front/f5-bigip-ltm" in found
    assert not any("waf" in name for name in found)


@pytest.mark.parametrize("value", [
    "nginx" + "A" * 37_000, "\u202ereversed", "</script><script>alert(1)</script>", "{x}{0}%s", "\ud83d\ude00 emoji",
    "\ud800 alone", "a\x00b\x7f", "",
], ids=["long", "bidi", "script", "format", "pair", "surrogate", "control", "empty"])
def test_hostile_header_values(value: str) -> None:
    raw = value.encode("utf-8", "surrogatepass")
    state = new_state()
    observer = observer_for(state)
    response = httpx.Response(
        200, headers=[(b"Server", raw)] + [(b"X-Many", b"1")] * 1000, request=httpx.Request("GET", f"{SITE}/"))
    asyncio.run(observer.hook("static")(response))
    assert not state.incomplete
    stored = json.dumps(state.to_state(), ensure_ascii=False)
    stored.encode("utf-8")
    assert len(stored) < 20_000 and not re.search("[\x00-\x1f\x7f-\x9f\u202a-\u202e]", stored)
    report = build_server_info(state)
    assert report is not None
    report.model_dump_json().encode("utf-8")


def test_text_is_cut_and_escaped() -> None:
    assert clean_text("a\x00\u202e\ud800b") == ("a\\u{0000}\\u{202E}\\u{D800}b", False)
    assert clean_text("\ud83d\ude00") == ("\U0001f600", False)
    text, cut = clean_text("\x01" * 5000)
    assert cut and len(text) == 256
    assert sample_url("https://u:p@a.example/x y?t=1#f") == "https://a.example/x y"


def test_answers_no_single_stack_gives_are_not_believed() -> None:
    """A decoy names everything at once. It is reported, but as weak evidence and with a note."""
    apache = CASES["Apache with PHP"][0][0]
    decoys = {
        "a header nobody sends": [page(404, NGINX_404, Server="nginx " + "Apache IIS " * 200)],
        "three servers in one place": [page(404, NGINX_404), apache, page(404, (
            '<!DOCTYPE html>\n<html style="height:100%">\n<head>\n<title> 404 Not Found\r\n</title></head>\n<body>Proudly '
            "powered by LiteSpeed Web Server</body></html>"))],
    }
    for name, answers in decoys.items():
        host = report_of(answers, urls=[f"{SITE}/x/{number}" for number in range(len(answers))]).hosts[0]
        assert "inconsistent_responses" in host.notes, name
        assert host.products and {(product.level, product.score_per_mille <= 300) for product in host.products} == {
            ("low", True)}, name


# --- conditions and shapes -----------------------------------------------------------------------


def test_conditions_are_about_one_response() -> None:
    """Two headers in different responses do not satisfy a rule that wants both."""
    rule = load_catalog().signatures["edge.header.heroku-reporting"]
    assert [name for name, _ in rule.conditions.present] == ["header:nel"]
    first = {"Reporting_Endpoints": 'heroku-nel="https://nel.heroku.com/reports?s=a&sid=b&ts=1"'}
    second = {"Nel": '{"report_to":"heroku-nel","max_age":3600}'}

    def matched(answers: list[Any]) -> bool:
        return any(entry.signature_id == rule.id for entry in report_of(answers).hosts[0].evidence)

    assert matched([page(200, "", **first, **second)])
    assert not matched([page(200, "", **first), page(200, "", **second)])


def test_evidence_names_the_response_it_came_from() -> None:
    answers = [page(200, "", Server="nginx"), page(404, NGINX_404, Server="nginx"), page(200, "", Server="nginx")]
    host = report_of(answers).hosts[0]
    found = {entry.signature_id: (entry.count, entry.url, entry.status) for entry in host.evidence}
    assert found["http.header.server-nginx"] == (3, f"{SITE}/p0", 200)
    assert {value for name, value in found.items() if name.startswith("http.page.nginx")} == {(1, f"{SITE}/p1", 404)}
    assert host.responses == {"2xx": 2, "4xx": 1}


def test_implied_products_stay_on_their_side() -> None:
    catalog = load_catalog()

    def supports(identifier: str) -> dict[tuple[str, str], int]:
        fact = ServerFact(origin="http://a.example:80", kind="header", field="x", value="1", signatures=(identifier,))
        return {(item.product_id, item.layer): item.weight
                for evidence in evidence_of(fact, fact.signatures, catalog) for item in evidence.supports}

    server = supports("app.asset.livewire")
    assert {("livewire", "app"), ("laravel", "app"), ("php", "app")} <= set(server) and len(set(server.values())) == 1
    assert set(supports("js.global.livewire-config")) == {("livewire", "client")}
    for identifier in catalog.signatures:
        if identifier.startswith("js."):
            # A rewrite in the build manifest is carried out by the server: the only exception.
            allowed = {"client", "service"} | ({"app"} if identifier == "js.finding.next-rewrite" else set())
            assert {layer for _, layer in supports(identifier)} <= allowed, identifier
    fact = ServerFact(origin="http://a.example:80", kind="header", field="x", value="1", signatures=("no.such.signature",))
    assert evidence_of(fact, fact.signatures, catalog) == []


def test_the_order_of_headers_needs_two_different_responses() -> None:
    ordered = [("Server", "x"), ("Date", NOW), ("Content-Type", "text/html"), ("Content-Length", "2"),
               ("Last-Modified", MODIFIED), ("Connection", "keep-alive"), ("ETag", '"x"'), ("Accept-Ranges", "bytes")]

    def orders(answers: list[Any], **options: Any) -> list[str]:
        host = report_of(answers, **options).hosts[0]
        return [entry.signature_id for entry in host.evidence if entry.family == "header_order"]

    once = [(200, ordered, "ok")]
    assert orders(once) == [] and orders(once * 2, urls=[f"{SITE}/a"] * 2) == []
    assert orders(once * 2) == ["http.order.nginx"]
    # A front server of HTTP/2 writes the names itself, so their order says nothing about the origin.
    assert orders(once * 2, version=b"HTTP/2") == []


def test_soft_404() -> None:
    same = [page(200, "<html><body><h1>Welcome</h1></body></html>")] * 2
    assert report_of(same, lane="manifest").hosts[0].notes == ["soft_404"]
    assert report_of(same, lane="static").hosts[0].notes == []


# --- limits --------------------------------------------------------------------------------------


def _fact(origin: str, field: str, *, value: str = "", kind: str = "header_name", url: str = "u", **more: Any) -> ServerFact:
    return ServerFact(origin=origin, kind=kind, field=field, value=value, lanes={"static"}, sample_url=url, **more)


def test_limits_do_not_depend_on_the_order() -> None:
    hosts = [f"http://h{number:03}.example:80" for number in range(MAX_SERVER_HOSTS + 26)]
    single = [("http://h000.example:80", f"x-{number}") for number in range(MAX_FACTS_PER_HOST + 60)]
    spread = [(host, f"x-{number}") for host in hosts[:40] for number in range(150)]
    for name, items in {"one host": single, "hosts": [(host, "x") for host in hosts], "all": spread}.items():
        seen = set()
        for seed in range(4):
            shuffled = items * 2
            random.Random(seed).shuffle(shuffled)
            store = FactStore()
            store.seeds = {hosts[-1]}
            for origin, field in shuffled:
                store.add(_fact(origin, field))
            state = store.to_state()
            assert len(state["facts"]) <= MAX_FACTS_TOTAL
            seen.add(json.dumps(state))
            again = FactStore()
            again.restore(json.loads(json.dumps(state)))
            assert again.to_state() == state
            if name == "hosts":
                # A scanned address is never pushed out by the names it links to.
                assert hosts[-1] in {fact["origin"] for fact in state["facts"]}
                assert len(state["dropped"]["hosts"]) == len(hosts) - MAX_SERVER_HOSTS
        assert len(seen) == 1, name


def test_what_a_signature_knows_outlives_a_flood() -> None:
    state = new_state()
    state.facts.add(_fact("http://a.example:80", "server", value="nginx", kind="header",
                          signatures=("http.header.server-nginx",)))
    for number in range(2000):
        state.facts.add(_fact("http://a.example:80", f"a-{number}"))
    report = build_server_info(state)
    assert report is not None
    assert [product.product_id for product in report.hosts[0].products] == ["nginx"]
    assert (report.state, report.reason_code) == ("partial", "evidence_limit") and report.hosts[0].truncated
    assert report.dropped.facts == 2001 - MAX_FACTS_PER_HOST
    state.note_report(report)
    assert state.note_details() == {"reason": "evidence_limit", "affected_hosts": 1, "dropped": report.dropped.facts}


def test_several_addresses_do_not_depend_on_the_order() -> None:
    for urls, expected in ((("/a", "/a", "/a"), False), (("/a", "/b", "/a"), True)):
        for order in itertools.permutations(urls):
            store = FactStore()
            for url in order:
                store.add(_fact("http://a:80", "etag", kind="validator", url=url))
            (fact,) = store.hosts["http://a:80"].facts.values()
            assert fact.several_urls is expected


def test_one_evidence_entry_per_identifier() -> None:
    rule = ("edge.header.cf-ray",)
    facts = [("/b", 200, rule, False), ("/a", 403, rule, True), ("/0", 200, (), False)]
    dumps = set()
    for order in itertools.permutations(facts * 2):
        state = new_state()
        for path, status, signatures, blocked in order:
            state.facts.add(_fact("http://a.example:80", "cf-ray", kind="header", value="<hex16>-ICN",
                                  url=f"http://a.example{path}", sample_status=status, signatures=signatures,
                                  block_page=blocked))
        report = build_server_info(state)
        assert report is not None
        dumps.add(report.model_dump_json())
    assert len(dumps) == 1
    (entry,) = ServerInfoReport.model_validate_json(dumps.pop()).hosts[0].evidence
    assert (entry.count, entry.url, entry.status) == (4, "http://a.example/a", 403)


# --- state ---------------------------------------------------------------------------------------


def test_state_round_trip_and_refusal() -> None:
    state = observe([answer for case, _ in CASES.values() for answer in case])
    stored = json.loads(json.dumps(state.to_state()))
    again = new_state()
    again.restore(json.loads(json.dumps(stored)))
    assert again.to_state() == stored and build_server_info(again) == build_server_info(state)
    changes = [
        (("version",), 2), (("version",), True), (("facts", 0, "value"), "x" * 300), (("facts", 0, "kind"), "cookie_value"),
        (("facts", 0, "count"), 0), (("facts", 0, "extra"), 1), (("facts", 0, "sample_status"), 7), (("responses",), []),
        (("extra",), 1), (("incomplete",), ["other"]), (("probed",), {"a": 1}), (("attempted",), [1]),
        (("dropped", "facts"), {"a": -1}), (("tls",), {"http://a:80": {}}), (("facts",), [stored["facts"][0]] * 2),
    ]
    for path, value in changes:
        broken = json.loads(json.dumps(stored))
        node = broken
        for step in path[:-1]:
            node = node[step]
        node[path[-1]] = value
        damaged = new_state()
        damaged.restore(broken)
        report = build_server_info(damaged)
        assert report is not None and not report.hosts, path
        assert (report.state, report.reason_code) == ("partial", "internal_error"), path


def test_state_is_absent_when_there_is_nothing_or_the_feature_is_off() -> None:
    assert new_state().to_state() is None
    off = new_state(enabled=False)
    observer = observer_for(off)
    assert response_hooks(observer, "static") == {} and off.to_state() is None and build_server_info(off) is None


def test_failures_cost_only_server_information(monkeypatch: pytest.MonkeyPatch) -> None:
    import bundleInspector.core.server_info.matching as matching

    def broken(*args: object, **kwargs: object) -> None:
        raise RuntimeError("boom secret-value")

    monkeypatch.setattr(matching, "matching_signatures", broken)
    state = new_state()
    observer = observer_for(state)
    response = httpx.Response(200, headers={"Server": "nginx"}, request=httpx.Request("GET", f"{SITE}/"))
    asyncio.run(observer.hook("static")(response))
    assert state.reason() == "internal_error"
    monkeypatch.setattr(FactStore, "to_state", broken)
    assert state.to_state() is None


# --- merge ---------------------------------------------------------------------------------------


def test_merging_targets_in_any_order() -> None:
    shared = "https://shared.example.com"
    one = report_of([page(200, "", Server="nginx/1.24.0"), page(404, NGINX_404)], urls=[f"{SITE}/", f"{shared}/x"])
    two = report_of([page(200, "", Server="nginx/1.24.0"), page(200, "", X_Powered_By="PHP/8.2.1")],
                    urls=[f"{shared}/", "https://two.example.com/"])
    before = (one.model_dump_json(), two.model_dump_json())
    parts = [("t-one", one), ("t-two", two), ("t-none", None)]
    merged = [merge_server_info(order) for order in itertools.permutations(parts)]
    assert len({report.model_dump_json() for report in merged if report}) == 1
    assert before == (one.model_dump_json(), two.model_dump_json())
    report = merged[0]
    assert report is not None
    hosts = {host.origin: host for host in report.hosts}
    assert hosts[f"{shared}:443"].target_ids == ["t-one", "t-two"]
    assert hosts[f"{shared}:443"].responses == {"2xx": 1, "4xx": 1}
    # The banner of one target and the error page of the other are judged together.
    assert products(report, f"{shared}:443")["front/nginx"].score_per_mille == 955
    assert merge_server_info([("t-one", None)]) is None


# --- connections ---------------------------------------------------------------------------------


class _Socket:
    def __init__(self, der: bytes, verified: bool) -> None:
        self._der = der
        self.context = type("Context", (), {"verify_mode": ssl.CERT_REQUIRED if verified else ssl.CERT_NONE})()

    def getpeercert(self, binary_form: bool = False) -> bytes:
        return self._der

    def cipher(self) -> tuple[str, str, int]:
        return "TLS_AES_256_GCM_SHA384", "TLSv1.3", 256

    def version(self) -> str:
        return "TLSv1.3"

    def selected_alpn_protocol(self) -> str | None:
        return "http/1.1"


class _Stream(httpx.AsyncByteStream):
    def __init__(self, address: tuple[str, int], connection: _Socket | None) -> None:
        self._info = {"server_addr": address, "ssl_object": connection}

    def get_extra_info(self, name: str) -> Any:
        return self._info.get(name)


def _certificate(name: str, issuer: str) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def named(text: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])

    return (
        x509.CertificateBuilder().subject_name(named(name)).issuer_name(named(issuer)).public_key(key.public_key())
        .serial_number(7).not_valid_before(start).not_valid_after(start + timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        .sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))


def _connections(items: list[tuple[str, bytes, bool]], state: Any = None, **options: Any) -> ServerInfoReport:
    state = state or new_state()
    observer = observer_for(state, ["*.example.com", "*.other.example", "*.third.example"], **options)

    async def run() -> None:
        for host, der, verified in items:
            response = httpx.Response(
                200, headers={"Server": "nginx"}, request=httpx.Request("GET", f"https://{host}/"),
                extensions={"http_version": b"HTTP/1.1", "network_stream": _Stream(("192.0.2.7", 443), _Socket(der, verified))})
            await observer.hook("static")(response)

    asyncio.run(run())
    assert not state.incomplete
    report = build_server_info(state)
    assert report is not None
    return report


def test_certificate_and_address() -> None:
    host = _connections([("app.example.com", _certificate("app.example.com", "Example CA"), True)]).hosts[0]
    assert host.tls is not None
    assert (host.tls.version, host.tls.cipher, host.tls.alpn) == ("TLSv1.3", "TLS_AES_256_GCM_SHA384", "http/1.1")
    assert (host.tls.san_count, host.tls.san_sample) == (1, ["app.example.com"])
    assert "Example CA" in (host.tls.issuer or "") and [address.ip for address in host.addresses] == ["192.0.2.7"]


def test_a_device_that_opens_tls_connections_is_recognized() -> None:
    names = ["app.example.com", "www.other.example"]
    opened = _connections([(name, _certificate(name, "Office Gateway"), False) for name in names])
    assert [host.notes for host in opened.hosts] == [["tls_interception_suspected"]] * 2
    # A public authority signs many unrelated sites; a connection it verified settles that.
    public = _connections([(names[0], _certificate(names[0], "Example CA"), True),
                           (names[1], _certificate(names[1], "Example CA"), False)])
    assert [host.notes for host in public.hosts] == [[], []]
    one_site = _connections([(name, _certificate(name, "Office Gateway"), False)
                             for name in ("app.example.com", "api.example.com")])
    assert [host.notes for host in one_site.hosts] == [[], []]


def _browser_only(state: Any, name: str, issuer: str) -> None:
    state.facts.add_tls(f"https://{name}:443", {
        "fingerprint": "", "verified": False, "version": "TLS 1.3", "cipher": None, "alpn": None, "issuer": issuer,
        "subject": name, "san_count": 0, "san_sample": []})


@pytest.mark.parametrize(("issuer", "with_verified", "suspected"), [
    ("Office Gateway", False, True), ("R11", True, False)])
def test_certificates_the_browser_saw(issuer: str, with_verified: bool, suspected: bool) -> None:
    """The browser does not say who vouches for a certificate, so it counts only on its own."""
    state = new_state()
    for name in ("app.example.com", "www.other.example"):
        _browser_only(state, name, issuer)
    items = [("www.third.example", _certificate("www.third.example", "Example CA"), True)] if with_verified else []
    report = _connections(items, state)
    noted = {host.host for host in report.hosts if "tls_interception_suspected" in host.notes}
    assert noted == ({"app.example.com", "www.other.example"} if suspected else set())


@pytest.mark.parametrize(("probes", "expected"), [([], []), (["dns"], ["dangling.example.com"])])
def test_names_that_do_not_resolve(monkeypatch: pytest.MonkeyPatch, probes: list[str], expected: list[str]) -> None:
    """They matter for the DNS probe only: such a name may point to a service nobody owns any more."""
    def refuse(*args: object, **kwargs: object) -> None:
        raise socket.gaierror(11001, "no such host")

    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    state = new_state(probes=probes)
    observer = observer_for(state)

    async def run() -> None:
        async with httpx.AsyncClient(
                transport=build_pinned_transport(max_connections=2), **response_hooks(observer, "static")) as client:
            for host in ("dangling.example.com", "elsewhere.example"):
                with pytest.raises(httpx.HTTPError):
                    await client.get(f"http://{host}/x?token=1")

    asyncio.run(run())
    assert sorted(state.facts.attempted) == expected
    if probes:
        again = new_state(probes=probes)
        again.restore(json.loads(json.dumps(state.to_state())))
        assert sorted(again.facts.attempted) == expected
