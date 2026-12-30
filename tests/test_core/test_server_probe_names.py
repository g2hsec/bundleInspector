"""DNS over HTTPS, aliases, mail policy, abandoned names, and addresses behind a CDN."""

from __future__ import annotations

import itertools
import json
import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from bundleInspector.collector.scope import ScopePolicy
from bundleInspector.config import ScopeConfig
from bundleInspector.core.server_info.probes import doh, domains, origin_leads, transport
from bundleInspector.core.server_info.probes.doh import DnsAnswer, parse_doh, txt_value
from bundleInspector.core.server_info.probes.domains import cname_chain, lookup_name, public_values
from bundleInspector.core.server_info.probes.mail_policy import (
    dmarc_names,
    dmarc_record,
    read_dmarc,
    read_spf,
)
from bundleInspector.core.server_info.probes.transport import Reply
from bundleInspector.core.server_info.report import merge_server_info
from bundleInspector.storage.models import ServerInfoReport
from tests.fixtures.probe_server import (
    Asked,
    FakeServer,
    Lab,
    make_certificate,
    no_waiting,
    products,
    reply,
)

SOA = "ns1.dns.example. host.dns.example. 1 2 3 4 5"


# --- the JSON form --------------------------------------------------------------------------------


def _body(**document: Any) -> bytes:
    return json.dumps(document).encode()


def _row(name: str, kind: int, data: str) -> dict[str, Any]:
    return {"name": name, "type": kind, "TTL": 60, "data": data}


def test_an_ordinary_answer() -> None:
    found = parse_doh(_body(Status=0, Answer=[
        _row("WWW.Example.com.", 5, "shop.cloudfront.net."), _row("shop.cloudfront.net.", 1, "192.0.2.1")],
        Authority=[_row("example.com.", 6, SOA)]), "A")
    assert found == DnsAnswer(True, 0, (("www.example.com", "shop.cloudfront.net"),), ("192.0.2.1",), "example.com")
    assert parse_doh(_body(Status=3), "A").missing and not parse_doh(_body(Status=2), "A").missing


@pytest.mark.parametrize("body", [
    b"", b"[]", b"null", b"<html>", b'{"Status":"0"}', b'{"Status":true}', b'{"Status":0,"Answer":{"0":1}}',
    b'{"Status":0,"Answer":[1]}', b'{"Status":0,"Answer":[{"type":1,"name":"a","data":5}]}',
    b'{"Status":0,"Answer":' + b"[" * 100_000, b'{"Status":0}' + b" " * (64 * 1024),
], ids=range(11))
def test_an_unknown_shape_says_nothing(body: bytes) -> None:
    assert parse_doh(body, "A") == doh.NO_ANSWER


@pytest.mark.parametrize("data, text", [
    ('"v=spf1 include:a" " -all"', "v=spf1 include:a -all"), ("v=spf1 -all", "v=spf1 -all"),
    (r'"a\"b\\c\059d"', 'a"b\\c;d'), ('""', ""), ('"' + "x" * 5000, ""),
], ids=["joined", "bare", "escapes", "empty", "endless"])
def test_a_text_in_several_strings(data: str, text: str) -> None:
    assert txt_value(data) == text


# --- names ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("host, name", [
    ("App.Example.com", "app.example.com"), ("bücher.example.net", "xn--bcher-kva.example.net"), ("192.0.2.1", None),
    ("::1", None), ("localhost", None), ("intranet", None), ("printer.local", None), ("api.corp", None), ("db.internal", None),
    ("a.test", None), ("x.example", None), ("a.b.home.arpa", None), ("1.2.3.4.5", None), ("a" * 250 + ".com", None),
], ids=lambda value: str(value)[:32])
def test_names_of_a_network_are_nobody_elses_business(host: str, name: str | None) -> None:
    assert lookup_name(host) == name


@pytest.mark.parametrize("hops, chain", [
    ([("b", "c"), ("a", "b")], ["b", "c"]), ([("a", "b"), ("b", "a")], ["b"]), ([("a", "a")], []), ([("x", "y")], []),
    ([("a", "")], []), ([(f"n{i}", f"n{i + 1}") for i in range(40)] + [("a", "n0")], [f"n{i}" for i in range(16)]),
])
def test_a_chain_of_aliases(hops: list[tuple[str, str]], chain: list[str]) -> None:
    assert cname_chain("a", hops) == chain


def test_only_public_addresses_are_kept() -> None:
    assert public_values(["8.8.8.8", "10.0.0.1", "127.0.0.1", "2001:4860:4860::8888", "x", "224.0.0.1", "100.64.0.1"]) == [
        "2001:4860:4860::8888", "8.8.8.8"]


# --- mail policy ----------------------------------------------------------------------------------


def _zone(records: Mapping[str, Iterable[str] | int]) -> Callable[[str, str], Any]:
    asked: list[str] = []

    async def lookup(name: str, rtype: str) -> DnsAnswer:
        asked.append(name)
        found = records.get(name)
        if isinstance(found, int):
            return DnsAnswer(True, found)
        return DnsAnswer(True, 0 if found is not None else 3, (), tuple(found or ()))

    lookup.asked = asked  # type: ignore[attr-defined]
    return lookup


async def test_the_services_that_may_send_mail() -> None:
    found = await read_spf("example.com", _zone({
        "example.com": ["google-site-verification=x", "v=spf1 ip4:192.0.2.7 ip4:198.51.100.0/24 ip6:2001:db8::7 a mx "
                        "include:_spf.example.com include:_spf.google.com ~all include:never.example.net"],
        "_spf.example.com": ["v=spf1 ip4:192.0.2.9/32 include:mailgun.org -all"],
        "_spf.google.com": ["v=spf1 include:_netblocks.google.com ip4:203.0.113.5 ~all"],
        "_netblocks.google.com": ["v=spf1 ip4:35.190.247.0/24 ~all"], "mailgun.org": ["v=spf1 ~all"]}))
    assert found is not None
    assert (found.policy, found.lookups, found.void_lookups, found.issues) == ("~all", 6, 0, [])
    assert found.includes == ["mailgun.org", "_spf.google.com"]
    assert found.addresses == ["192.0.2.7", "2001:db8::7", "192.0.2.9"]


@pytest.mark.parametrize("records, policy, lookups, voids, issues", [
    ({"a.com": ["v=spf1 redirect=b.com"], "b.com": ["v=spf1 mx -all"]}, "-all", 2, 0, []),
    ({"a.com": ["v=spf1 redirect=b.com ?all"], "b.com": ["v=spf1 -all"]}, "?all", 0, 0, []),
    ({"a.com": ["v=spf1 include:b.com -all"], "b.com": ["v=spf1 include:a.com +all"]}, "-all", 2, 0, ["loop"]),
    ({"a.com": ["v=spf1 include:%{i}.b.com -all"]}, "-all", 1, 0, ["macro"]),
    ({"a.com": ["v=spf1 include:b.com include:c.com -all"]}, "-all", 2, 2, ["no_record", "no_record"]),
    ({"a.com": ["v=spf1 -all", "v=spf1 ~all"]}, None, 0, 0, ["multiple_records"]),
    ({"a.com": ["v=spf1"]}, None, 0, 0, []), ({"a.com": ["v=spf1 ALL"]}, "+all", 0, 0, []),
    ({"a.com": ["v=spf1 include:b.com -all"], "b.com": 2}, "-all", 1, 0, ["inconclusive"]),
    ({"a.com": ["v=spf1 a:x.com mx:y.com ptr exists:z.com ip4:bad nonsense=( -all"]}, "-all", 4, 0, []),
])
async def test_an_spf_record(
    records: dict[str, Any], policy: str | None, lookups: int, voids: int, issues: list[str],
) -> None:
    found = await read_spf("a.com", _zone(records))
    assert found is not None
    assert (found.policy, found.lookups, found.void_lookups, found.issues) == (policy, lookups, voids, issues)


async def test_a_domain_without_mail_policy() -> None:
    assert await read_spf("a.com", _zone({"a.com": ["v=spf10 -all", "spf2.0/pra -all"]})) is None
    assert await read_dmarc("a.com", _zone({})) is None


async def test_a_policy_without_end_is_read_thirty_times_at_most() -> None:
    zone = _zone({f"n{i}.com": [f"v=spf1 {' '.join(f'include:n{i * 8 + j}.com' for j in range(1, 9))} -all"] for i in range(200)})
    found = await read_spf("n0.com", zone)
    assert found is not None and "query_cap" in found.issues and len(zone.asked) == 30  # type: ignore[attr-defined]


def test_the_names_a_receiver_asks() -> None:
    """The example of RFC 9989, section 4.10."""
    assert dmarc_names("a.b.c.d.e.f.g.h.i.j.mail.example.com") == [
        "a.b.c.d.e.f.g.h.i.j.mail.example.com", "g.h.i.j.mail.example.com", "h.i.j.mail.example.com", "i.j.mail.example.com",
        "j.mail.example.com", "mail.example.com", "example.com", "com"]
    assert dmarc_names("example.com") == ["example.com", "com"]


@pytest.mark.parametrize("values, tags", [
    (["v=DMARC1; p=reject; P=none; rua=mailto:a@b"], {"v": "DMARC1", "p": "reject", "rua": "mailto:a@b"}),
    (["v = DMARC1 ;p=none"], {"v": "DMARC1", "p": "none"}), (["v=dmarc1; p=none"], None), (["v=DMARC12; p=none"], None),
    (["v=DMARC1; p=none", "v=DMARC1; p=reject"], None), (["v=DMARC1; p=none", "other"], {"v": "DMARC1", "p": "none"}),
])
def test_a_dmarc_record(values: list[str], tags: dict[str, str] | None) -> None:
    assert dmarc_record(values) == tags


@pytest.mark.parametrize("domain, records, found", [
    ("example.com", {"example.com": "p=reject; sp=none"}, ("reject", "none", "example.com", [])),
    ("shop.example.com", {"example.com": "p=reject; sp=quarantine"}, ("quarantine", "quarantine", "example.com", [])),
    ("shop.example.com", {"example.com": "p=reject"}, ("reject", "reject", "example.com", [])),
    ("shop.example.com", {"shop.example.com": "p=none", "example.com": "p=reject"}, ("none", "none", "shop.example.com", [])),
    ("example.com", {"example.com": "p=reject; t=y; pct=20; ri=1; rf=afrf"}, (
        "reject", "reject", "example.com", ["testing", "legacy_tag:pct", "legacy_tag:rf", "legacy_tag:ri"])),
    ("example.com", {"example.com": "p=perhaps"}, ("none", "none", "example.com", ["policy_missing_or_invalid"])),
    ("a.b.co.uk", {"b.co.uk": "p=quarantine", "co.uk": "p=reject; psd=y"}, ("quarantine", "quarantine", "b.co.uk", [])),
    ("a.b.example.com", {"b.example.com": "p=none; psd=n", "example.com": "p=reject"}, ("none", "none", "b.example.com", [])),
])
async def test_which_dmarc_policy_applies(domain: str, records: dict[str, str], found: tuple[Any, ...]) -> None:
    zone = _zone({f"_dmarc.{name}": [f"v=DMARC1; {text}"] for name, text in records.items()})
    result = await read_dmarc(domain, zone)
    assert result == dict(zip(("policy", "subdomain_policy", "source_domain", "issues"), found, strict=True))


async def test_a_lost_answer_makes_the_policy_unknown() -> None:
    found = await read_dmarc("example.com", _zone({"_dmarc.example.com": 2}))
    assert found is not None and found["issues"] == ["inconclusive"] and found["policy"] is None


# --- the whole survey -----------------------------------------------------------------------------

Records = dict[tuple[str, str], Any]
_NUMBERS = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}


class Dns:
    """A resolver on loopback that knows a few names."""

    def __init__(self, records: Records) -> None:
        self.records, self.asked = records, list[tuple[str, str]]()
        self.zones = {name for name, kind in records if kind == "SOA"}

    def __call__(self, asked: Asked) -> bytes:
        query = parse_qs(urlsplit(asked.target).query)
        name, kind = query["name"][0], query["type"][0]
        self.asked.append((name, kind))
        if self.records.get((name, "RCODE")) is not None:
            return reply(body=_body(Status=self.records[(name, "RCODE")]), kind="application/dns-json")
        rows, at = [], name
        while kind != "CNAME" and len(rows) < 10 and (
                target := self.records.get((at, "CNAME"), self.records.get((f"*.{at.partition('.')[2]}", "CNAME")))):
            rows.append(_row(f"{at}.", 5, f"{target}."))
            at = target
        values = self.records.get((at, kind), [])
        rows += [_row(f"{at}.", _NUMBERS[kind], value) for value in values]
        exists = any(known == at for known, _ in self.records) or any(known.endswith(f".{at}") for known, _ in self.records)
        zone = next((zone for zone in (at, *doh.parents(at)) if zone in self.zones), "com")
        document: dict[str, Any] = {"Status": 0 if exists else 3, "Answer": rows}
        if not values:
            document["Authority"] = [_row(f"{zone}.", 6, SOA)]
        return reply(body=_body(**document), kind="application/dns-json")


EXAMPLE: Records = {
    ("example.com", "SOA"): [SOA], ("example.com", "A"): ["93.184.215.14"], ("example.com", "NS"): ["ns-1.awsdns-01.com."],
    ("example.com", "MX"): ["10 aspmx.l.google.com.", "20 mail.example.com."], ("mail.example.com", "A"): ["93.184.215.20"],
    ("example.com", "TXT"): ['"v=spf1 include:_spf.google.com ip4:93.184.215.30 " "-all"', '"MS=ms12345678"'],
    ("_spf.google.com", "TXT"): ['"v=spf1 ip4:35.190.247.0/24 ~all"'], ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=reject"'],
    ("www.example.com", "CNAME"): "d111111abcdef8.cloudfront.net", ("d111111abcdef8.cloudfront.net", "A"): ["13.32.1.1"],
}


async def _survey(
    records: Records, monkeypatch: pytest.MonkeyPatch, hosts: Iterable[str] = ("www.example.com",), *,
    prepare: Callable[[Lab], None] = lambda lab: None, groups: tuple[str, ...] = ("dns",),
) -> tuple[Lab, Dns, Any]:
    no_waiting(monkeypatch)
    dns = Dns(records)
    async with FakeServer(dns) as server:
        monkeypatch.setitem(doh.DOH_ENDPOINTS, "cloudflare", (f"{server.origin}/dns-query", ()))
        lab = Lab(groups, scope=ScopePolicy(ScopeConfig(allowed_domains=["*.example.com", "example.com", "*.example.net"])))
        for name in hosts:
            host = lab.state.facts.host(f"https://{name}:443")
            assert host is not None
            host.responses["200"] = 1
        prepare(lab)
        report = await lab.run()
        assert all(asked.method == "GET" and "cookie" not in asked.headers for asked in server.asked)
        return lab, dns, report


async def test_what_dns_says_about_a_domain(monkeypatch: pytest.MonkeyPatch) -> None:
    lab, dns, report = await _survey(EXAMPLE, monkeypatch)
    assert [domain.model_dump(mode="json", exclude_defaults=True) for domain in report.domains] == [{
        "domain": "example.com",
        "cname_chains": [{"name": "www.example.com", "hops": ["d111111abcdef8.cloudfront.net"], "rcode": "NOERROR",
                          "hop_products": ["cloudfront"]}],
        "nameservers": [{"name": "ns-1.awsdns-01.com", "product_id": "aws-route53"}],
        "mail_exchangers": [{"name": "aspmx.l.google.com", "product_id": "google-workspace"}, {"name": "mail.example.com"}],
        "spf": {"policy": "-all", "lookups": 1, "providers": ["google-workspace"]},
        "dmarc": {"policy": "reject", "subdomain_policy": "reject", "source_domain": "example.com"},
        "txt_services": ["Microsoft 365"],
    }]
    assert ("edge", "cloudfront") in products(report.hosts[0])
    assert lab.rows("*") == {"dns": (len(dns.asked), "completed", None)}
    assert report.counts.probe_requests == len(dns.asked) and len(set(dns.asked)) == len(dns.asked)
    neighbours = [name for name, _ in dns.asked if re.fullmatch(r"[0-9a-f]{16}\.example\.com", name)]
    assert len(neighbours) == 1 and neighbours[0] not in report.model_dump_json()
    assert not any(name.count(".") < 1 and kind != "TXT" for name, kind in dns.asked)


async def test_a_record_for_every_name_is_reported_once(monkeypatch: pytest.MonkeyPatch) -> None:
    records: Records = {("example.com", "SOA"): [SOA], ("*.example.com", "CNAME"): "none.azurewebsites.net"}
    _, _, report = await _survey(records, monkeypatch, ("a.example.com", "b.example.com"))
    domain = report.domains[0]
    assert [chain.wildcard for chain in domain.cname_chains] == [True, True]
    assert [(row.name, row.state) for row in domain.takeover_candidates] == [("*.example.com", "needs_owner_check")]


async def test_a_suffix_ends_at_a_dot(monkeypatch: pytest.MonkeyPatch) -> None:
    records = {**EXAMPLE, ("www.example.com", "CNAME"): "evilcloudfront.net", ("evilcloudfront.net", "A"): ["8.8.4.4"]}
    _, _, report = await _survey(records, monkeypatch)
    assert report.domains[0].cname_chains[0].hop_products == [""] and not report.hosts[0].products


def _saw_text(text: str) -> Callable[[Lab], None]:
    return lambda lab: lab.state.lead("https://www.example.com:443").note_services([text])  # type: ignore[union-attr]


@pytest.mark.parametrize("changes, marks, state", [
    # The text of the service and its name in DNS.
    ({("www.example.com", "CNAME"): "shop.s3.amazonaws.com", ("shop.s3.amazonaws.com", "A"): ["52.216.1.1"]},
     "dns.takeover.aws-s3", "listed_claimable"),
    ({("www.example.com", "CNAME"): "shop.s3-website-eu-west-1.amazonaws.com",
      ("shop.s3-website-eu-west-1.amazonaws.com", "A"): ["52.216.1.1"]}, "dns.takeover.aws-s3", "listed_claimable"),
    # A bucket of this form belongs to one account.
    ({("www.example.com", "CNAME"): "shop-123456789012-eu-west-1-an.s3.eu-west-1.amazonaws.com",
      ("shop-123456789012-eu-west-1-an.s3.eu-west-1.amazonaws.com", "A"): ["52.216.1.1"]}, "dns.takeover.aws-s3", None),
    # The text alone, or the name alone.
    ({}, "dns.takeover.aws-s3", None),
    ({("www.example.com", "CNAME"): "shop.github.io", ("shop.github.io", "A"): ["185.199.108.153"]}, "", None),
    # A name of the service that does not exist.
    ({("www.example.com", "CNAME"): "shop.eu-west-1.elasticbeanstalk.com"}, "", "needs_owner_check"),
    ({("www.example.com", "CNAME"): "shop.x7k2.eu-west-1.elasticbeanstalk.com"}, "", None),
    # The resolver could not tell.
    ({("www.example.com", "CNAME"): "shop.eu-west-1.elasticbeanstalk.com",
      ("shop.eu-west-1.elasticbeanstalk.com", "TXT"): ["x"]}, "", "inconclusive"),
    # A domain nobody owns.
    ({("www.example.com", "CNAME"): "shop.gone-for-good.net"}, "", "needs_owner_check"),
    ({("www.example.com", "CNAME"): "old.example.com"}, "", None),
], ids=["s3", "s3-website", "account-bucket", "text-only", "name-only", "beanstalk", "beanstalk-random", "no-address",
        "unregistered", "own-name"])
async def test_names_that_point_to_nothing(
    changes: Records, marks: str, state: str | None, monkeypatch: pytest.MonkeyPatch,
) -> None:
    records = {**EXAMPLE, **changes}
    _, dns, report = await _survey(records, monkeypatch, prepare=_saw_text(marks) if marks else lambda lab: None)
    found = report.domains[0].takeover_candidates
    assert [row.state for row in found] == ([state] if state else [])
    assert all(row.name == "www.example.com" and row.evidence.startswith("CNAME ") for row in found)
    assert not any("api" in name for name, _ in dns.asked)


async def test_a_resolver_that_fails_is_asked_no_more(monkeypatch: pytest.MonkeyPatch) -> None:
    no_waiting(monkeypatch)
    async with FakeServer(lambda asked: reply(500, "x", phrase="No")) as server:
        monkeypatch.setitem(doh.DOH_ENDPOINTS, "cloudflare", (f"{server.origin}/dns-query", ()))
        lab = Lab(["dns"], scope=ScopePolicy(ScopeConfig(allowed_domains=["*.example.com"])))
        for number in range(12):
            host = lab.state.facts.host(f"https://h{number}.example.com:443")
            assert host is not None
            host.responses["200"] = 1
        report = await lab.run()
        assert len(server.asked) <= 3 + doh.MAX_AT_ONCE
        assert lab.rows("*")["dns"][1:] == ("failed", "resolver_unavailable")
        assert (report.state, report.reason_code, report.domains) == ("partial", "resolver_unavailable", [])


async def test_many_hosts_share_a_limit_and_the_rest_is_counted(monkeypatch: pytest.MonkeyPatch) -> None:
    names = [f"h{number:03}.example.com" for number in range(150)]
    records: Records = {("example.com", "SOA"): [SOA], ("example.com", "NS"): ["ns1.example.com."], **{(name, "A"): ["93.184.215.14"] for name in names}}

    def attempted(lab: Lab) -> None:  # the browser was refused by them
        for name in names:
            lab.state.facts.attempt(name)

    lab, dns, report = await _survey(records, monkeypatch, prepare=attempted)
    assert len(dns.asked) <= doh.MAX_LOOKUPS and lab.rows("*")["dns"][1:] == ("stopped", "probe_budget")
    assert report.dropped.domains > 0 and [domain.domain for domain in report.domains] == ["example.com"]


async def test_a_scan_of_a_loopback_address_asks_nobody(monkeypatch: pytest.MonkeyPatch) -> None:
    lab, dns, report = await _survey({}, monkeypatch, ("127.0.0.1", "localhost"))
    assert not dns.asked and lab.rows("*") == {"dns": (0, "skipped", None)} and report.state == "collected"


def test_the_resolver_checks_who_answers() -> None:
    assert all(url.startswith("https://") for url, _ in doh.DOH_ENDPOINTS.values())
    assert ("edns_client_subnet", "0.0.0.0/0") in doh.DOH_ENDPOINTS["google"][1]


# --- the address behind a CDN ---------------------------------------------------------------------

PAGE = ('<html><head><title>Example Shop</title><script src="/a.0f1e2d3c4b.js"></script><script src="/b.9a8b7c6d5e.js">'
        "</script></head></html>")
CLOUDFRONT = [
    ("Content-Type", "text/html"), ("Via", "1.1 3f38de15abcd0123456789abcdef0123.cloudfront.net (CloudFront)"),
    ("X-Amz-Cf-Pop", "ICN54-C1"), ("X-Amz-Cf-Id", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123==")]
CANDIDATE = "93.184.215.30"


async def _origin_lab(allowed: Iterable[str] = (), body: str = PAGE) -> Lab:
    lab = Lab(["origin"], scope=ScopePolicy(ScopeConfig(allowed_domains=["www.example.com", "db.example.com", *allowed])))
    await lab.collect("https://www.example.com/", headers=CLOUDFRONT, body=body)
    await lab.collect("https://db.example.com/")
    lab.state.facts.host("https://www.example.com:443")
    return lab


def _sent_to(monkeypatch: pytest.MonkeyPatch, answer: bytes | None) -> list[tuple[str, int, bytes]]:
    """Stands in for the network: a candidate is a public address, which a test must not contact."""
    sent: list[tuple[str, int, bytes]] = []

    class Stream:
        def get_extra_info(self, name: str) -> None:
            return None

    async def connect(address: str, port: int, **options: Any) -> Stream:
        assert options["server_name"] == "www.example.com"
        if answer is None:
            raise httpx.ConnectError("no")
        sent.append((address, port, b""))
        return Stream()

    async def exchange(stream: Any, payload: bytes, wait: Any, **options: Any) -> tuple[bytes, str]:
        sent[-1] = (*sent[-1][:2], payload)
        return answer or b"", "complete"

    no_waiting(monkeypatch)
    monkeypatch.setattr(origin_leads.transport, "connect", connect)
    monkeypatch.setattr(origin_leads.transport, "exchange", exchange)
    return sent


@pytest.mark.parametrize("allowed", [[], ["93.184.215.*"], ["*"], ["93.184.215.31"]])
async def test_an_address_that_is_not_written_in_the_scope_is_only_listed(
    allowed: list[str], monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent = _sent_to(monkeypatch, reply(200, PAGE))
    lab = await _origin_lab(allowed)
    lab.state.leads["https://www.example.com:443"].note_records([("spf", CANDIDATE)])
    report = await lab.run()
    assert not sent and [row.model_dump() for row in report.origin_candidates] == [{
        "host": "www.example.com", "address": CANDIDATE, "target_ids": [], "source": "spf", "contacted": False,
        "outcome": "not_contacted"}]
    assert lab.rows("https://www.example.com:443") == {"origin": (0, "skipped", None)}


ONE_SIGN = '<html><head><title>Example Shop</title></head></html>'


@pytest.mark.parametrize("answer, outcome", [
    (reply(200, PAGE), "matches"), (reply(200, ONE_SIGN), "differs"), (reply(403, PAGE, phrase="Forbidden"), "not_reachable"),
    (reply(200, "<html>hosting</html>"), "differs"), (None, "not_reachable"), (b"garbage", "not_reachable"),
], ids=["same", "title-only", "refused", "other-site", "no-connection", "no-http"])
async def test_a_written_address_gets_one_ordinary_request(
    answer: bytes | None, outcome: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent = _sent_to(monkeypatch, answer)
    lab = await _origin_lab([CANDIDATE])
    lab.state.leads["https://www.example.com:443"].note_records([("dns_record", CANDIDATE), ("mx", CANDIDATE), ("spf", "93.184.215.99")])
    report = await lab.run()
    found = {row.address: (row.source, row.contacted, row.outcome) for row in report.origin_candidates}
    assert found == {CANDIDATE: ("mx", True, outcome), "93.184.215.99": ("spf", False, "not_contacted")}
    if answer is not None:
        assert sent == [(CANDIDATE, 443, transport.raw_request("www.example.com", "/", user_agent="Mozilla/5.0 (probe test)"))]
    assert lab.rows("https://www.example.com:443") == {"origin": (1, "completed", None)}
    count = len(sent)
    await lab.run()  # a resumed scan asks nothing again
    assert len(sent) == count and lab.report().origin_candidates == report.origin_candidates


async def test_where_candidates_come_from(monkeypatch: pytest.MonkeyPatch) -> None:
    _sent_to(monkeypatch, None)
    lab = await _origin_lab(body=PAGE + f'<a href="http://{CANDIDATE}/x">x</a><a href="http://10.0.0.5/">y</a>')
    lab.connected("https://db.example.com/", "93.184.215.44")
    lab.connected("https://www.example.com/", "13.32.1.1")
    lab.state.leads["https://www.example.com:443"].note_records([
        ("dns_record", "13.32.1.1"), ("dns_record", "104.16.1.1"), ("mx", "93.184.215.44")])
    report = await lab.run()
    assert {(row.address, row.source) for row in report.origin_candidates} == {
        ("93.184.215.44", "unproxied_host"), (CANDIDATE, "page_content")}  # nothing of a CDN itself
    assert all(row.host == "www.example.com" for row in report.origin_candidates)


def test_targets_of_one_domain_are_one_entry() -> None:
    def part(**changes: Any) -> ServerInfoReport:
        return ServerInfoReport.model_validate({
            "catalog_version": "x", "catalog_digest": "x", "probes": ["dns", "origin"], **changes})

    chains = [{"name": f"{name}.example.com", "hops": ["x.cloudfront.net"], "hop_products": ["cloudfront"]} for name in "ab"]
    gone = {"name": "a.example.com", "service": "dns.takeover.aws-s3", "state": "listed_claimable", "evidence": "CNAME x"}
    listed = {"host": "a.example.com", "address": CANDIDATE, "source": "spf", "contacted": False, "outcome": "not_contacted"}
    parts = [
        ("t-one", part(
            domains=[{"domain": "example.com", "cname_chains": chains[:1], "spf": {"policy": "-all", "lookups": 1},
                      "mail_exchangers": [{"name": "mx.example.com"}], "txt_services": ["B"]}],
            origin_candidates=[listed], counts={"probe_requests": 7})),
        ("t-two", part(
            domains=[{"domain": "example.com", "cname_chains": chains, "mail_exchangers": [{"name": "mx.example.com"}],
                      "txt_services": ["A"], "takeover_candidates": [gone]}, {"domain": "example.net"}],
            origin_candidates=[{**listed, "contacted": True, "outcome": "matches"}], counts={"probe_requests": 5},
            dropped={"domains": 2})),
        ("t-three", None),
    ]
    merged = [merge_server_info(order) for order in itertools.permutations(parts)]
    assert all(report == merged[0] for report in merged) and merged[0] is not None
    first, second = merged[0].domains
    assert (first.domain, first.target_ids, second.domain, second.target_ids) == (
        "example.com", ["t-one", "t-two"], "example.net", ["t-two"])
    assert [chain.name for chain in first.cname_chains] == ["a.example.com", "b.example.com"]
    assert [server.name for server in first.mail_exchangers] == ["mx.example.com"] and first.txt_services == ["A", "B"]
    assert first.spf is not None and [row.state for row in first.takeover_candidates] == ["listed_claimable"]
    assert [(row.outcome, row.target_ids) for row in merged[0].origin_candidates] == [("matches", ["t-one", "t-two"])]
    assert (merged[0].counts.probe_requests, merged[0].dropped.domains) == (12, 2)


def test_one_sign_is_not_enough() -> None:
    lead = _lead()
    tls = _summary()

    def signs(body: str = "", headers: Iterable[tuple[str, str]] = (), certificate: bytes | None = None) -> set[str]:
        answer = Reply(b"", "complete", 200, "OK", (("Content-Type", "text/html"), *headers), body.encode())
        return origin_leads.signs("www.example.com", lead, tls, answer, certificate, "https://www.example.com/", _catalog())

    assert signs(PAGE) == {"title", "assets"} and signs(ONE_SIGN) == {"title"}
    assert signs(PAGE.replace("9a8b7c6d5e", "0000000000")) == {"title"}  # one common file can be a library
    assert signs(certificate=CERTIFICATE.der) == {"certificate"}
    assert signs(certificate=make_certificate(("www.example.com",)).der) == set()
    cloudflare = {"organizational_unit": "CloudFlare Origin SSL Certificate Authority", "organization": "CloudFlare, Inc."}
    assert signs(certificate=make_certificate(("*.example.com",), "x", **cloudflare).der) == {"certificate"}
    assert signs(certificate=make_certificate(("*.example.org",), "x", **cloudflare).der) == set()
    assert signs(headers=[("ETag", '"abc"')]) == set()  # a tag that proves nothing


CERTIFICATE = make_certificate(("www.example.com",))


def _summary() -> dict[str, Any]:
    from bundleInspector.core.server_info.certificates import read_certificate

    return read_certificate(CERTIFICATE.der)[1]


def _catalog() -> Any:
    from bundleInspector.core.server_info.catalog import load_catalog

    return load_catalog()


def _lead() -> Any:
    from bundleInspector.core.server_info.leads import Leads

    return Leads(first_page="https://www.example.com/", title="Example Shop", etag='"abc"',
                 assets=["a.0f1e2d3c4b.js", "b.9a8b7c6d5e.js"])


def test_the_private_endings_are_not_looked_up() -> None:
    assert {"local", "internal", "corp", "test"} <= domains._PRIVATE
