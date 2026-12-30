"""Verdicts: exact scores, layers, contradictions and versions, whatever the order of the evidence."""

from __future__ import annotations

import itertools
import random
from fractions import Fraction

import pytest

from bundleInspector.core.server_info.fusion import Item, Verdict, fuse, support
from bundleInspector.core.server_info.versions import VersionClaim, parse_version, resolve_version

FORKS = {"nginx": ("openresty", "tengine", "angie")}
FAMILY_KINDS = {
    "banner": "declared", "parser_error_page": "behaviour", "app_error_page": "behaviour", "validator": "behaviour",
    "h2_settings": "behaviour", "header_order": "behaviour", "network": "external", "dns": "external",
    "tls": "behaviour", "byterange": "behaviour",
}
SLOTS = {"cloudflare": "cdn", "php": "language", "go": "language", "express": "framework"} | dict.fromkeys(
    ("tomcat", "jetty", "undertow"), "app_server")


def item(product: str, layer: str, family: str, weight: int, fact: str = "", **changes: object) -> Item:
    return Item(**{  # type: ignore[arg-type]
        "product": product, "layer": layer, "slot": SLOTS.get(product, "web_server"), "family": family,
        "weight": weight, "kind": FAMILY_KINDS.get(family, "artefact"), "fact": fact, **changes})


def verdict(items: list[Item], product: str, layer: str) -> tuple[int, str | None]:
    found = fuse(items, FORKS).get((layer, product), Verdict(0, None, Fraction(0), (), ()))
    return found.score, found.level


IIS = item("iis", "front", "banner", 700, "server=Microsoft-IIS/10.0")
ETAG = "validator=nginx"
JSESSIONID = [item(name, "origin", "cookie_name", 300, "cookie=JSESSIONID") for name in ("tomcat", "jetty", "undertow")]
APACHE_ORIGIN = [item("apache", "origin", "parser_error_page", 850, "404"),
                 item("apache", "origin", "validator", 850, "etag=apache")]

CASES: dict[str, tuple[list[Item], dict[tuple[str, str], tuple[int, str | None]]]] = {
    "A hidden banner": (
        [item("nginx", "front", "parser_error_page", 850), item("nginx", "front", "h2_settings", 350),
         item("nginx", "front", "header_order", 250)],
        {("nginx", "front"): (926, "high")}),
    "B one family counts once": (
        [item("apache", "front", "banner", 700), item("apache", "front", "banner", 650)],
        {("apache", "front"): (700, "medium")}),
    "C a claim against behaviour": (
        [IIS, item("nginx", "front", "parser_error_page", 850), item("nginx", "front", "h2_settings", 350)],
        {("nginx", "front"): (735, "medium"), ("iis", "front"): (185, "low")}),
    "D two layers do not compete": (
        [item("cloudflare", "edge", "vendor_header", 900), item("cloudflare", "edge", "network", 900),
         item("cloudflare", "edge", "banner", 700), item("tomcat", "origin", "cookie_name", 300),
         item("tomcat", "origin", "icon", 550), item("tomcat", "origin", "parser_error_page", 850)],
        {("cloudflare", "edge"): (990, "confirmed"), ("tomcat", "origin"): (952, "confirmed")}),
    "D without behaviour or an outside source": (
        [item("cloudflare", "edge", "vendor_header", 900), item("cloudflare", "edge", "cookie_name", 900),
         item("cloudflare", "edge", "banner", 700)],
        {("cloudflare", "edge"): (990, "high")}),
    "E an icon alone": ([item("tomcat", "origin", "icon", 550)], {("tomcat", "origin"): (550, "medium")}),
    "F two weak families": (
        [item("php", "app", "banner", 700), item("php", "app", "cookie_name", 450)], {("php", "app"): (835, "high")}),
    "G two complete error pages": (
        [item("tomcat", "origin", "parser_error_page", 850, "x"), item("jetty", "origin", "parser_error_page", 850, "y")],
        {("tomcat", "origin"): (459, "low"), ("jetty", "origin"): (459, "low")}),
    "H one declared name": ([item("express", "app", "banner", 700)], {("express", "app"): (700, "medium")}),
    "I shared entity tag": (
        [item("nginx", "front", "banner", 700, "server=nginx"), item("nginx", "origin", "validator", 850, ETAG),
         item("nginx", "front", "header_order", 250, "order=nginx"), item("h2o", "origin", "validator", 300, ETAG)],
        {("nginx", "front"): (966, "confirmed"), ("h2o", "front"): (0, None), ("h2o", "origin"): (0, None)}),
    "J a fork inherits": (
        [item("openresty", "front", "banner", 700, "server=openresty"), item("nginx", "origin", "validator", 850, ETAG),
         item("nginx", "front", "header_order", 250, "order=nginx")],
        {("openresty", "front"): (966, "confirmed"), ("nginx", "front"): (0, None)}),
    "K a cookie of several servers": (
        [*JSESSIONID, item("tomcat", "origin", "parser_error_page", 850, "page"),
         item("tomcat", "origin", "icon", 550, "icon")],
        {("tomcat", "origin"): (952, "confirmed"), ("jetty", "origin"): (0, None), ("undertow", "origin"): (0, None)}),
    "K the cookie alone": (JSESSIONID, {(name, "origin"): (187, None) for name in ("tomcat", "jetty", "undertow")}),
    "L a weak hint against a banner": (
        [item("apache", "front", "banner", 700, "server=Apache"), item("nginx", "front", "header_order", 250, "order")],
        {("apache", "front"): (636, "medium"), ("nginx", "front"): (90, None)}),
    "M a server behind another": (
        [item("nginx", "front", "banner", 700, "server"), item("nginx", "front", "parser_error_page", 850, "505"),
         *APACHE_ORIGIN],
        {("nginx", "front"): (955, "confirmed"), ("apache", "origin"): (977, "confirmed")}),
    "N a false banner, passive evidence only": (
        [IIS, item("nginx", "origin", "parser_error_page", 850, "404"), item("nginx", "origin", "validator", 850, ETAG)],
        {("nginx", "front"): (928, "medium"), ("iis", "front"): (49, "low")}),
    "P1 two files and a boundary": (
        [item("nginx", "origin", "validator", 850, ETAG), item("h2o", "origin", "validator", 300, ETAG),
         item("nginx", "origin", "byterange", 750, "boundary")],
        {("nginx", "front"): (962, "confirmed"), ("h2o", "front"): (0, None)}),
    "P2 without a file": (
        [item("nginx", "front", "parser_error_page", 850, "505"), item("nginx", "front", "h2_settings", 350, "settings"),
         item("nginx", "front", "tls", 400, "alpn")],
        {("nginx", "front"): (941, "high")}),
    "P3 an Apache that says it is IIS": (
        [IIS, item("apache", "front", "tls", 800, "alpn"), item("apache", "origin", "validator", 750, "etag"),
         item("apache", "origin", "parser_error_page", 850, "404")],
        {("apache", "front"): (967, "medium"), ("iis", "front"): (22, "low")}),
    "P4 a server without a name behind a CDN": (
        [item("cloudflare", "edge", "network", 900), item("cloudflare", "edge", "vendor_header", 900),
         item("tomcat", "origin", "parser_error_page", 850), item("tomcat", "origin", "icon", 550)],
        {("cloudflare", "edge"): (990, "confirmed"), ("tomcat", "origin"): (932, "high")}),
    "P5 two answers of one kind": (
        [item("go", "app", "parser_error_page", 800, "400"), item("go", "app", "parser_error_page", 600, "404"),
         item("go", "app", "h2_settings", 350, "settings")],
        {("go", "app"): (870, "high")}),
}


@pytest.mark.parametrize("name", CASES)
def test_documented_scores_in_every_order(name: str) -> None:
    items, expected = CASES[name]
    for order in itertools.permutations(items):
        found = fuse(order, FORKS)
        assert {key: verdict(list(order), *key) for key in expected} == expected
        reported = {(product, layer) for (layer, product), result in found.items() if result.level}
        assert reported == {key for key, (_, level) in expected.items() if level}


def test_only_a_real_contradiction_is_marked() -> None:
    marked = {
        name: {product for (_, product), result in fuse(items, FORKS).items() if "declared_contradicted" in result.notes}
        for name, (items, _) in CASES.items()}
    assert {name: products for name, products in marked.items() if products} == {
        "C a claim against behaviour": {"iis"}, "N a false banner, passive evidence only": {"iis"},
        "P3 an Apache that says it is IIS": {"iis"}}


def test_what_a_wrong_name_implies_is_as_doubtful_as_the_name() -> None:
    windows = item("windows", "origin", "banner", 700, IIS.fact, slot="os")
    behaviour = [item("nginx", "front", "parser_error_page", 850, "505"), item("nginx", "front", "h2_settings", 350, "h2")]
    alone = fuse([IIS, windows], FORKS)
    assert (alone["origin", "windows"].level, alone["origin", "windows"].notes) == ("medium", ())
    doubted = fuse([IIS, windows, *behaviour], FORKS)
    assert (doubted["origin", "windows"].level, doubted["origin", "windows"].notes) == ("low", ("declared_contradicted",))
    # Something else says the same.
    other = item("windows", "origin", "validator", 500, "etag", slot="os")
    assert fuse([IIS, windows, other, *behaviour], FORKS)["origin", "windows"].notes == ()


def test_without_two_layers_the_same_servers_would_compete() -> None:
    single = [item("nginx", "front", "banner", 700, "server"), item("nginx", "front", "parser_error_page", 850, "505"),
              *(item("apache", "front", entry.family, entry.weight, entry.fact) for entry in APACHE_ORIGIN)]
    assert (verdict(single, "nginx", "front")[0], verdict(single, "apache", "front")[0]) == (323, 661)


def test_three_strong_rivals_are_all_shown() -> None:
    items = [item(name, "origin", family, 850, f"{name}{family}")
             for name in ("tomcat", "jetty", "undertow") for family in ("parser_error_page", "validator")]
    assert {verdict(items, name, "origin")[1] for name in ("tomcat", "jetty", "undertow")} == {"low"}


def test_more_evidence_for_one_product_never_lowers_its_level() -> None:
    """The added evidence is of a kind the product already has; a first kind can move it between layers."""
    order = [None, "low", "medium", "high", "confirmed"]
    random_source = random.Random(20261228)
    families = ["banner", "parser_error_page", "validator", "header_order", "cookie_name", "icon"]
    for _ in range(1500):
        items = [item(random_source.choice(("tomcat", "jetty", "undertow")), "origin", random_source.choice(families),
                      random_source.choice((200, 300, 550, 700, 850)), f"f{number}") for number in range(5)]
        product = items[0].product
        kinds = {entry.kind for entry in items if entry.product == product}
        extra = item(product, "origin", random_source.choice(families), 850, "new")
        if extra.kind not in kinds:
            continue
        before, after = verdict(items, product, "origin"), verdict([*items, extra], product, "origin")
        assert order.index(after[1]) >= order.index(before[1]), (items, extra)


def test_unverified_signatures_stop_at_medium() -> None:
    items = [item("tomcat", "origin", family, 600, family, verified=False) for family in ("icon", "parser_error_page", "validator")]
    assert verdict(items, "tomcat", "origin") == (936, "medium")
    assert verdict([*items[:2], item("tomcat", "origin", "validator", 600, "validator")], "tomcat", "origin")[1] == "high"


def test_support_limits() -> None:
    assert support([item("nginx", "front", "banner", 700), item("nginx", "front", "proxy_header", 700, kind="declared")]) == Fraction(7, 10)
    assert support([item("nginx", "front", "network", 950)]) == Fraction(9, 10)
    assert support([item("nginx", "front", family, 900) for family in ("network", "tls", "validator")]) == Fraction(99, 100)


def test_only_the_outer_cdn_stays_at_the_edge() -> None:
    items = [item("cloudflare", "edge", "network", 900, "address"), item("cloudflare", "edge", "vendor_header", 900, "ray"),
             item("fastly", "edge", "vendor_header", 900, "served-by", slot="cdn")]
    outer = fuse(items, FORKS, "cloudflare")
    assert outer["edge", "cloudflare"].level == "confirmed"
    assert outer["front", "fastly"].level == "medium" and outer["front", "fastly"].notes == ("layer_uncertain",)
    unknown = fuse(items, FORKS)
    assert {layer for layer, _ in unknown} == {"edge"}


def test_a_server_name_behind_a_cdn_has_no_certain_layer() -> None:
    items = [item("cloudflare", "edge", "vendor_header", 900, "ray"), item("nginx", "front", "banner", 700, "server")]
    result = fuse(items, FORKS)
    assert result["origin", "nginx"].notes == ("layer_uncertain",)


def test_a_third_layer_known_by_behaviour_alone_is_low() -> None:
    items = [item("cloudflare", "edge", "vendor_header", 900, "ray"),
             item("nginx", "front", "parser_error_page", 850, "505"), *APACHE_ORIGIN]
    assert fuse(items, FORKS)["origin", "apache"].level == "low"
    named = [*items, item("apache", "origin", "banner", 700, "footer")]
    assert fuse(named, FORKS)["origin", "apache"].level == "confirmed"


def claim(text: str = "", kind: str = "declared", **limits: str) -> VersionClaim:
    return VersionClaim(kind, 700, f"{kind}{text}{limits}", text, **limits)


@pytest.mark.parametrize(("claims", "expected"), [
    ([claim("1.24.0")], ("1.24.0", "1.24.0", "1.24.1", "declared", False)),
    ([claim("1.24"), claim("1.24.0")], ("1.24.0", "1.24.0", "1.24.1", "declared", False)),
    ([claim("2.4.52-1ubuntu4.6")], ("2.4.52-1ubuntu4.6", "2.4.52", "2.4.53", "declared", False)),
    ([claim("10.0"), claim(minimum="8.5", kind="behaviour")], ("10.0", "10.0", "10.1", "declared", False)),
    # A behaviour that this version does not have is believed more than the banner.
    ([claim("1.18.0"), claim(minimum="1.21", kind="behaviour")], ("", "1.21", None, "behaviour", True)),
    ([claim(minimum="4.0", kind="behaviour"), claim(maximum_exclusive="5.2", kind="artefact")],
     ("", "4.0", "5.2", "behaviour", False)),
    ([claim("5.1", "behaviour")], ("", "5.1", "5.2", "behaviour", False)),
    ([claim("1.24.0"), claim("1.25.0")], ("1.24.0", "1.24.0", "1.24.1", "declared", True)),
])
def test_versions(claims: list[VersionClaim], expected: tuple[object, ...]) -> None:
    for order in itertools.permutations(claims):
        result = resolve_version(order)
        assert result is not None
        assert (result.text, result.minimum, result.maximum_exclusive, result.basis, result.contradicted) == expected


def test_a_version_without_a_number_is_ignored() -> None:
    assert parse_version("unknown") is None and parse_version("v3.2") == (3, 2)
    assert resolve_version([claim("unknown")]) is None
