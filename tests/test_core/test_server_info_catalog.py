"""The packaged catalogue: strict loading, wrong rules of other tools, overlaps and matching time."""

from __future__ import annotations

import json
import time
from itertools import pairwise
from typing import Any

import pytest

from bundleInspector.core.server_info import catalog as model
from bundleInspector.core.server_info.catalog import (
    ServerCatalogError,
    catalog_digest,
    load_catalog,
    parse_catalog,
    read_catalog_files,
)
from bundleInspector.core.server_info.cookies import COOKIE_SHAPES
from bundleInspector.core.server_info.facts import ServerFact
from bundleInspector.core.server_info.fusion import EXCLUSIVE_SLOTS
from bundleInspector.core.server_info.matching import (
    ResponseView,
    compare,
    evidence_of,
    matching_signatures,
)
from bundleInspector.core.server_info.report import judge
from bundleInspector.core.server_info.response_facts import (
    ETAG_DECODERS,
    ORDER_RESULTS,
    read_validator,
)
from tests.fixtures.server_info import MODIFIED, MODIFIED_AT, levels, page, products, report_of

CATALOG = load_catalog()


def matches(field: str, value: str, **view: Any) -> set[str]:
    return set(matching_signatures(ResponseView(values={field: [value]}, **view), field, value, CATALOG))


def supported(field: str, value: str, **view: Any) -> set[str]:
    return {product for identifier in matches(field, value, **view)
            for product, _, _ in CATALOG.signatures[identifier].supports}


# --- loading ---------------------------------------------------------------------------------------


def _changed(file: str, change: Any) -> dict[str, bytes]:
    contents = dict(read_catalog_files())
    document = json.loads(contents[file])
    change(document)
    contents[file] = json.dumps(document).encode()
    return contents


def _signature(document: dict[str, Any], **changes: Any) -> None:
    document["signatures"][0].update(changes)


def _add_product(document: dict[str, Any], name: str, **changes: Any) -> None:
    document["products"][name] = {
        "name": name, "vendor": "", "categories": ["library"], "layer": "client", "family_of": [], "implies": [], **changes}


@pytest.mark.parametrize(("file", "change"), [
    ("signatures_edge.json", lambda d: d.update(schema=2)),
    ("signatures_edge.json", lambda d: d.update(extra=1)),
    ("signatures_edge.json", lambda d: d["signatures"][0].pop("notes")),
    ("signatures_edge.json", lambda d: _signature(d, unknown=1)),
    ("signatures_edge.json", lambda d: _signature(d, field="header:")),
    ("signatures_edge.json", lambda d: _signature(d, field="telepathy")),
    ("signatures_edge.json", lambda d: _signature(d, id=d["signatures"][1]["id"])),
    ("signatures_edge.json", lambda d: _signature(d, match={"type": "contains", "value": "x"})),
    ("signatures_edge.json", lambda d: _signature(d, match={"type": "exact"})),
    ("signatures_edge.json", lambda d: _signature(d, supports=[{"product": "nobody", "layer": "edge", "weight": 100}])),
    ("signatures_edge.json", lambda d: _signature(d, supports=[{"product": "cloudflare", "layer": "edge", "weight": 990}])),
    ("signatures_edge.json", lambda d: _signature(d, supports=[{"product": "cloudflare", "layer": "attic", "weight": 100}])),
    ("signatures_edge.json", lambda d: _signature(d, kind="external")),
    ("signatures_edge.json", lambda d: _signature(d, weight_class="heavy")),
    ("signatures_edge.json", lambda d: _signature(d, value_policy="everything")),
    ("signatures_edge.json", lambda d: _signature(d, status="unverified")),
    ("signatures_edge.json", lambda d: _signature(d, notes=["great"])),
    ("products.json", lambda d: _add_product(d, "new", family_of=["nobody"])),
    ("products.json", lambda d: _add_product(d, "new", implies=["nobody"])),
    ("products.json", lambda d: _add_product(d, "new", layer="attic")),
    ("products.json", lambda d: _add_product(d, "new", categories=[])),
    ("products.json", lambda d: _add_product(d, "Bad Name")),
    ("products.json", lambda d: (_add_product(d, "one", implies=["two"]), _add_product(d, "two", implies=["one"]))),
    ("products.json", lambda d: (_add_product(d, "a1", implies=["a2"]), _add_product(d, "a2", implies=["a3"]),
                                 _add_product(d, "a3", implies=["a4"]), _add_product(d, "a4"))),
    ("network_ranges.json", lambda d: next(iter(d["sets"].values()))["prefixes"].append("10.0.0.1/8")),
])
def test_a_damaged_catalogue_is_refused(file: str, change: Any) -> None:
    with pytest.raises(ServerCatalogError):
        parse_catalog(_changed(file, change))


def test_loading_refuses_other_content(monkeypatch: pytest.MonkeyPatch) -> None:
    contents = dict(read_catalog_files())
    assert catalog_digest(contents) == model.CATALOG_SHA256
    contents["products.json"] = contents["products.json"].replace(b"nginx", b"nginy", 1)
    monkeypatch.setattr(model, "read_catalog_files", lambda: contents)
    load_catalog.cache_clear()
    try:
        with pytest.raises(ServerCatalogError):
            load_catalog()
    finally:
        monkeypatch.undo()
        load_catalog.cache_clear()
    for broken in (b'{"schema": 1, "schema": 1, "products": {}}', b"[]", b"{", b"\xff"):
        with pytest.raises(ServerCatalogError):
            parse_catalog({**read_catalog_files(), "products.json": broken})


# --- rules that other tools have wrong --------------------------------------------------------------

HAPROXY_403 = "<html><body><h1>403 Forbidden</h1>\nRequest forbidden by administrative rules.\n</body></html>\n"


def _conditions(match: dict[str, Any]) -> list[dict[str, Any]]:
    return [match, *(inner for part in match.get("of", ()) for inner in _conditions(part))]


def test_every_rule_names_a_result_the_observer_can_report() -> None:
    """A misspelled order, decoder or cookie structure would be a rule that never matches."""
    named: dict[str, set[str]] = {"ordered_names": set(), "decoder": set(), "cookie_shape": set()}
    for file, content in read_catalog_files().items():
        for entry in json.loads(content).get("signatures", ()) if file.endswith(".json") else ():
            for condition in _conditions(entry["match"]):
                if condition["type"] in ("ordered_names", "decoder"):
                    named[condition["type"]].add(condition.get("result") or condition["name"])
            if entry["field"] == "cookie_shape" and entry["match"]["type"] == "exact":
                named["cookie_shape"].add(entry["match"]["value"])
    assert all(named.values())
    assert named["ordered_names"] <= ORDER_RESULTS
    assert named["decoder"] <= ETAG_DECODERS
    assert named["cookie_shape"] <= COOKIE_SHAPES


def test_wrong_rules_of_other_tools_are_not_repeated() -> None:
    def found(*answers: Any) -> set[str]:
        return {name.split("/")[1] for name in levels(list(answers))}

    assert found(page(403, HAPROXY_403)) == {"haproxy"}
    assert found(page(200, "", Via="1.1 google")) == {"google-cloud-load-balancing", "google-cloud"}
    assert found(page(403, "", Server="AkamaiGHost")) == {"akamai"}
    storage = found(page(200, "", x_amz_request_id="ABCDEF0123456789", x_amz_id_2="abc/def+ghi="))
    assert "aws-s3" in storage and not storage & {"aws-waf", "aws-elb", "aws-alb"}
    assert found(page(400, "Bad Request: malformed request syntax, invalid request message framing")) == set()
    for name in ("envoy", "squarespace", "keycdn", "edgecast", "fastly", "litespeed"):
        assert not [entry for entry in CATALOG.products.values()
                    if entry.id == name and "waf" in entry.categories], name
    words = "<html><body>apache nginx access denied ray id: not acceptable StrictHttpFirewall</body></html>"
    assert not {"apache-httpd", "nginx", "cloudflare"} & found(page(406, words))
    assert "aws-ec2" not in supported("dns:CNAME", "ec2-203-0-113-1.compute-1.amazonaws.com") & {"cloudfront"}
    assert not any(CATALOG.products[name].slot == "cdn"
                   for name in supported("dns:CNAME", "x.eu-west-1.elb.amazonaws.com"))
    for cookie in ("laravel_session", "laravel-session"):
        assert "laravel" in supported("cookie_name", cookie)


# --- roles and edges --------------------------------------------------------------------------------


@pytest.mark.parametrize(("answer", "present", "absent"), [
    (page(200, "", Server="cloudflare", CF_RAY="8f1c2ab34d5e6f70-ICN"), {"cloudflare"}, {"cloudflare-waf"}),
    (page(403, "", CF_Mitigated="challenge"), {"cloudflare", "cloudflare-waf"}, set()),
    (page(202, "", x_amzn_waf_action="challenge"), {"aws-waf"}, set()),
    (page(200, "", x_amzn_waf_action="challenge"), set(), {"aws-waf"}),
    (page(200, "", Set_Cookie="TSID=0123456789abcdef"), set(), {"f5-advanced-waf", "f5-bigip-ltm"}),
    (page(200, "", x_envoy_internal="true"), set(), {"envoy"}),
    (page(200, "", X_Cache="TCP_HIT"), set(), {"akamai", "azure-front-door"}),
    (page(404, "404 page not found\n", "text/plain; charset=utf-8", X_Content_Type_Options="nosniff"), {"go"}, {"traefik"}),
])
def test_roles(answer: Any, present: set[str], absent: set[str]) -> None:
    found = {name.split("/")[1] for name in levels([answer])}
    assert present <= found and not absent & found, found


def test_a_weak_cookie_stays_weak() -> None:
    assert set(levels([page(200, "", Set_Cookie="cookiesession1=678A3E0DABCDEFGHIJKLMNOPQRSTUV12")]).values()) <= {"low"}


def test_the_block_page_of_f5_keeps_no_support_number() -> None:
    body = ("<html><head><title>Request Rejected</title></head><body>The requested URL was rejected. Please consult with your "
            "administrator.<br><br>Your support ID is: 1234567890123456789<br><br></body></html>")
    report = report_of([page(200, body)])
    assert any("f5" in name for name in products(report)) and "1234567890123456789" not in report.model_dump_json()


@pytest.mark.parametrize(("name", "expected"), [
    ("x.global.fastly.net", {"fastly"}), ("notfastly.net", set()), ("fastly.net.example.org", set()),
    ("x.s3.amazonaws.com", {"aws-s3"}), ("my-bucket.s3.ap-northeast-2.amazonaws.com", {"aws-s3"}),
    ("X.S3.Amazonaws.com.", {"aws-s3"}), ("x.edgecastcdn.net", set()),
])
def test_dns_suffixes(name: str, expected: set[str]) -> None:
    assert supported("dns:CNAME", name) == expected


def test_an_ended_service_stays_visible_without_a_product() -> None:
    assert matches("dns:CNAME", "x.edgecastcdn.net")


def test_the_closest_dns_rule_wins() -> None:
    assert len(matches("dns:CNAME", "x.s3.amazonaws.com")) == 1
    assert "azure-edge" in supported("dns:CNAME", "x.azureedge.net")


def test_addresses() -> None:
    for name, address in (("cloudflare", "104.16.132.229"), ("cloudflare", "::ffff:104.16.132.229"),
                          ("cloudflare", "2606:4700::6810:84e5")):
        assert name in supported("address", address), address
    assert supported("address", "192.0.2.10") == set() == supported("address", "not an address")
    assert supported("address", "75.2.60.5") == {"netlify"}
    # Every list is sorted and disjoint, so one search finds the only entry an address can be in.
    for name, ranges in CATALOG.ranges.items():
        for version in ranges.starts:
            pairs = list(zip(ranges.starts[version], ranges.ends[version], strict=True))
            assert all(end < start for (_, end), (start, _) in pairwise(pairs)), name


def test_an_address_of_two_lists_belongs_to_the_narrower_service() -> None:
    import ipaddress

    ranges = CATALOG.ranges
    shared = next(
        str(ipaddress.ip_address(start)) for start in ranges["cloudfront"].starts[4]
        if start and str(ipaddress.ip_address(start)) in ranges["cloudfront"])
    assert "cloudfront" in supported("address", shared) and "aws-ec2" not in supported("address", shared)


# --- validators, names, versions -------------------------------------------------------------------


@pytest.mark.parametrize(("status", "headers", "length", "expected"), [
    (200, {"last-modified": MODIFIED, "etag": f'"{MODIFIED_AT:x}-5"', "content-length": "5"}, None, True),
    (200, {"last-modified": MODIFIED, "etag": f'W/"{MODIFIED_AT:x}-5"'}, 5, True),
    (200, {"last-modified": MODIFIED, "etag": f'"{MODIFIED_AT + 1:x}-5"', "content-length": "5"}, None, False),
    (200, {"last-modified": MODIFIED, "etag": '"0123456789abcdef"', "content-length": "5"}, None, False),
    (200, {"last-modified": MODIFIED, "date": MODIFIED, "etag": f'"{MODIFIED_AT:x}-5"', "content-length": "5"}, None, False),
    (200, {"last-modified": MODIFIED, "etag": '"' + "a" * 400 + '"', "content-length": "5"}, None, False),
    (200, {"etag": f'"{MODIFIED_AT:x}-5"', "content-length": "5"}, None, False),
])
def test_entity_tags(status: int, headers: dict[str, str], length: int | None, expected: bool) -> None:
    assert bool(read_validator(status, headers, length)) is expected


@pytest.mark.parametrize(("server", "product", "version"), [
    ("nginx/1.24.0", "nginx", "1.24.0"), ("Apache/2.4.57 (Debian)", "apache-httpd", "2.4.57"),
    ("Microsoft-IIS/10.0", "iis", "10.0"), ("openresty/1.25.3.1", "openresty", "1.25.3.1"),
    ("Apache/2.4.65 (Unix) PHP/8.1.2", "php", "8.1.2"),
])
def test_banners(server: str, product: str, version: str) -> None:
    found = {item.product_id: item for item in products(report_of([page(200, "", Server=server)])).values()}
    assert found[product].version.text == version


def test_other_apache_projects_are_not_the_web_server() -> None:
    for server in ("Apache-Coyote/1.1", "Apache Tomcat/4.1.12", "Apache Traffic Server/9.2", "ApacheBench/2.3"):
        assert "apache-httpd" not in {name.split("/")[1] for name in levels([page(200, "", Server=server)])}, server


# --- one product at a time -------------------------------------------------------------------------

_RESPONSE_FIELDS = ("header", "header_name", "cookie_name", "cookie_shape", "body", "title", "html_meta", "html_attr", "asset_path")


def _related(one: str, other: str) -> bool:
    products_ = CATALOG.products
    named = {one, *products_[one].implies, *products_[one].family_of}
    for step in list(named):
        named |= {*products_[step].implies, *products_[step].family_of}
    return other in named


# One value that names two products which are both there.
_NAMES_TWO = {
    "edge.header.server-azure-blob": "http-sys", "edge.header.server-modsecurity": "apache-httpd",
    "http.header.server-nginx-passenger": "nginx", "http.header.server-os-ubuntu": "nginx",
}


def test_an_example_of_one_product_names_no_rival() -> None:
    """The positive examples of a signature, seen by the whole catalogue."""
    entries = [entry for name in model.SIGNATURE_FILES[:3]
               for entry in json.loads(read_catalog_files()[name])["signatures"]]
    wrong = []
    for entry in entries:
        signature = CATALOG.signatures[entry["id"]]
        if signature.field.partition(":")[0] not in _RESPONSE_FIELDS or not signature.supports:
            continue
        own = {product for product, _, _ in signature.supports}
        for example in entry["tests"]["positive"]:
            if not isinstance(example, str):
                continue
            status = next(iter(sorted(signature.conditions.statuses)), None) or 100 * next(
                iter(sorted(signature.conditions.status_classes)), 2)
            view = ResponseView(status=status, values={signature.field: [example]}, body_length=len(example))
            evidence = []
            for body in (False, True):
                for identifier in matching_signatures(view, signature.field, example, CATALOG, body=body):
                    fact = ServerFact(origin="http://a.example:80", kind="header", field="x", value=example[:200],
                                      signatures=(identifier,), sample_status=status)
                    evidence += evidence_of(fact, fact.signatures, CATALOG)
            for product in judge(evidence, CATALOG)[0]:
                known = CATALOG.products[product.product_id]
                if known.id == _NAMES_TWO.get(entry["id"]):
                    continue
                if known.slot in EXCLUSIVE_SLOTS and product.level != "low" and not any(
                        _related(name, known.id) or _related(known.id, name) for name in own):
                    wrong.append((entry["id"], example[:60], known.id, product.level))
    assert wrong == []


# --- time ------------------------------------------------------------------------------------------


def _hostile_texts(literal: str, example: str, size: int) -> list[str]:
    seed = literal or example or "a"
    return [
        (seed * (size // len(seed) + 1))[:size],
        ((example[:-1] or "a") * (size // max(len(example) - 1, 1) + 1))[:size],
        (seed + "a" * size)[:size], (seed + "0." * size)[:size], (seed + " " * size)[:size],
    ]


def test_every_pattern_is_fast_on_hostile_text() -> None:
    entries = {entry["id"]: entry for name in model.SIGNATURE_FILES
               for entry in json.loads(read_catalog_files()[name])["signatures"]}
    slow = []
    for signature in CATALOG.signatures.values():
        example = next((text for text in entries[signature.id]["tests"]["positive"] if isinstance(text, str)), "")
        for matcher in signature.matcher.walk():
            if matcher.type != "regex":
                continue
            field = matcher.field or signature.field
            searched = field.partition(":")[0] in model.SEARCH_FIELDS
            for text in _hostile_texts(matcher.literal[0], example, 65536 if searched else 1024):
                find = matcher.pattern.search if searched else matcher.pattern.fullmatch
                best = min(_timed(find, text) for _ in range(1))
                if best > 0.25:
                    best = min(best, *(_timed(find, text) for _ in range(2)))
                if best > 0.25:
                    slow.append((signature.id, round(best, 3)))
    assert slow == []


def _timed(action: Any, *arguments: Any) -> float:
    start = time.perf_counter()
    action(*arguments)
    return time.perf_counter() - start


def test_a_whole_page_is_matched_quickly() -> None:
    texts = ["<" * 65536, "<html " * 11000, "<title>" * 9000, "Error 404 not found nginx apache " * 2000]

    def match_all(text: str) -> None:
        view = ResponseView(status=404, values={"body": [text], "title": [text[:1024]]}, body_length=len(text))
        for field in ("body", "title"):
            for value in view.values[field]:
                matching_signatures(view, field, value, CATALOG, body=True)

    match_all("warm")
    assert max(min(_timed(match_all, text) for _ in range(3)) for text in texts) < 1.0


def test_comparisons_do_not_depend_on_a_locale() -> None:
    """`re.ASCII`: other digits and letters are not a version or a name."""
    rule = CATALOG.signatures["http.header.server-nginx"]
    view = ResponseView()
    assert compare(rule.matcher, rule.field, "nginx/1.24.0", view, CATALOG)
    assert compare(rule.matcher, rule.field, "nginx/\u0661.\u0662\u0664", view, CATALOG) in (None, "nginx/\u0661.\u0662\u0664")
    assert all(matcher.pattern.flags & 256 for signature in CATALOG.signatures.values()
               for matcher in signature.matcher.walk() if matcher.type == "regex")
