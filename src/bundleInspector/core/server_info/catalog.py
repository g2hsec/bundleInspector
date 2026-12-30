"""The packaged signature catalogue: strict loading, closed sets and the per-field index.

Loading checks the structure and compiles a pattern when it is first needed. The rules for patterns,
examples and licences are checked by ``scripts/update_server_catalog.py --check`` and the tests;
``CATALOG_SHA256`` ties the data to those checks.
"""

from __future__ import annotations

import bisect
import hashlib
import ipaddress
import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from importlib.resources import files
from typing import Any, get_args

from bundleInspector.storage.models import (
    ServerCategory,
    ServerEvidenceFamily,
    ServerEvidenceKind,
    ServerLayer,
)

CATALOG_VERSION = "2026.12.0"
CATALOG_SHA256 = "e0ada470fc6303874e0988b4d11fd399dc02f483f3736716128a8b69f46917ac"

CATALOG_SCHEMA = 1
SIGNATURE_FILES = (
    "signatures_edge.json", "signatures_http.json", "signatures_app.json", "icon_hashes.json",
    "dns_suffixes.json",
)
DATA_FILES = (
    "products.json", *SIGNATURE_FILES, "network_ranges.json", "takeover_services.json",
    "txt_services.json", "THIRD_PARTY_NOTICES.txt",
)
MAX_FILE_BYTES = 1024 * 1024
MAX_RANGES_BYTES = 4 * 1024 * 1024

SIGNATURE_KEYS = frozenset({
    "id", "field", "match", "supports", "family", "kind", "weight_class", "value_policy", "conditions",
    "versions", "notes", "valid_until", "status", "calibration", "false_positives", "source",
    "source_licence", "retrieved", "tests",
})
CONDITION_KEYS = frozenset({
    "statuses", "status_classes", "max_body_bytes", "requires_present", "requires_absent",
})
SIGNATURE_NOTES = frozenset({"family_only", "content_only", "development_page"})
LICENCES = frozenset({
    "own", "MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "CC0-1.0", "CC-BY-4.0",
    "provider-published",
})
# Fields without a name, fields whose name is required, and `cookie_shape`, which allows both.
PLAIN_FIELDS = frozenset({
    "header_name", "header_set", "header_order", "status_line", "cookie_name", "cookie_shape",
    "derived_name", "body", "title", "json_keys", "asset_path", "source_map", "validator",
    "byterange", "h2_settings", "alpn_reply", "sni_reply", "icon_hash", "address", "graphql",
})
NAMED_FIELDS = frozenset({
    "header", "cookie_shape", "html_meta", "html_attr", "script", "method", "protocol", "certificate",
    "dns",
})
SCRIPT_KINDS = frozenset({
    "global", "global_prefix", "version", "banner", "text", "finding", "host_suffix",
    "source_namespace", "source_package", "runtime",
})
PROTOCOL_PROBES = frozenset({
    "http99", "http12", "no-host", "long-url", "plain-on-tls", "tls-hello", "tls-ticket",
})
METHOD_PROBES = frozenset({"FOO", "OPTIONS"})
CERTIFICATE_ITEMS = frozenset({
    "subject.CN", "subject.O", "subject.OU", "subject.L", "subject.ST", "subject.C", "subject.email",
    "issuer.CN", "issuer.O", "issuer.OU", "issuer.L", "subject_names", "issuer_names", "san",
    "san_count", "self_signed", "ca", "lifetime_days", "intermediate_lifetime_days",
})
DNS_TYPES = frozenset({"CNAME", "HTTPS", "PTR", "NS", "MX", "TXT", "SPF"})
# Known only once a body has been read, and searched instead of compared as a whole.
BODY_FIELDS = frozenset({"body", "title", "json_keys", "html_meta", "html_attr", "asset_path"})
SEARCH_FIELDS = frozenset({"body", "title", "html_attr", "script", "graphql"})
# Compared per origin: the probes use connections of their own.
PROBE_FIELDS = frozenset({
    "method", "protocol", "h2_settings", "alpn_reply", "sni_reply", "byterange", "icon_hash", "graphql",
})
# Kept as sent even when no signature knows the value: an unknown server name is worth reporting.
KEPT_HEADERS = frozenset({"server", "x-powered-by", "via"})
MATCH_KEYS: dict[str, frozenset[str]] = {
    "exact": frozenset({"value"}), "exact_ci": frozenset({"value"}),
    "prefix_ci": frozenset({"value"}), "contains_ci": frozenset({"value"}),
    "regex": frozenset({"pattern"}), "all_of": frozenset({"of"}), "any_of": frozenset({"of"}),
    "ordered_names": frozenset({"result"}), "name_case": frozenset({"title", "lower"}),
    "key_order": frozenset({"keys"}), "icon_hash": frozenset({"mmh3", "md5", "sha256"}),
    "ip_range": frozenset({"set"}), "dns_suffix": frozenset({"suffix"}),
    "settings": frozenset({"settings", "ordered", "only", "window_update"}),
    "decoder": frozenset({"name", "min_files", "size"}),
}
_ARTEFACT, _BEHAVIOUR = frozenset({"artefact"}), frozenset({"behaviour"})
_ANY_FAMILY: frozenset[str] = frozenset(get_args(ServerEvidenceFamily))
# weight_class -> families, kinds, limit when verified, limit when only secondary (None: not allowed)
WEIGHT_CLASSES: dict[str, tuple[frozenset[str], frozenset[str], int, int | None]] = {
    "ip_range": (frozenset({"network"}), frozenset({"external"}), 900, 600),
    "edge_header_value": (frozenset({"vendor_header", "proxy_header"}), _ARTEFACT, 900, 600),
    "derived_name": (frozenset({"derived_name"}), _ARTEFACT, 900, None),
    "parser_error_page": (frozenset({"parser_error_page"}), _BEHAVIOUR, 850, 600),
    "app_error_page": (frozenset({"app_error_page", "block_page", "graphql"}), _BEHAVIOUR, 850, 600),
    "etag_many": (frozenset({"validator"}), _BEHAVIOUR, 850, None),
    "etag_one": (frozenset({"validator"}), _BEHAVIOUR, 750, None),
    "etag_time": (frozenset({"validator"}), _BEHAVIOUR, 500, None),
    "boundary": (frozenset({"byterange"}), _BEHAVIOUR, 850, 600),
    "default_certificate": (frozenset({"certificate"}), _ARTEFACT, 850, 600),
    "alpn_unknown": (frozenset({"tls"}), _BEHAVIOUR, 800, None),
    "version_reply": (frozenset({"protocol"}), _BEHAVIOUR, 800, None),
    "cookie_shape": (frozenset({"cookie_value"}), _ARTEFACT, 800, 600),
    "dns_name": (frozenset({"dns"}), frozenset({"external"}), 800, 600),
    "own_name": (frozenset({"vendor_header", "cookie_name", "status_line"}), _ARTEFACT | _BEHAVIOUR, 700, 500),
    "header_set": (frozenset({"header_set"}), _ARTEFACT, 700, 500),
    "declared_name": (frozenset({"banner", "proxy_header"}), frozenset({"declared"}), 700, 600),
    "own_path": (frozenset({"asset_path", "html_marker", "js_marker", "source_map"}), _ARTEFACT, 600, 450),
    "icon_two": (frozenset({"icon"}), _ARTEFACT, 550, None),
    "icon_one": (frozenset({"icon"}), _ARTEFACT, 450, 450),
    "session_name": (frozenset({"cookie_name"}), _ARTEFACT, 450, 400),
    "family_reaction": (frozenset({"tls", "status_line", "protocol"}), _BEHAVIOUR, 400, None),
    "h2_settings": (frozenset({"h2_settings"}), _BEHAVIOUR, 350, None),
    "shared_name": (frozenset({"cookie_name", "vendor_header", "proxy_header"}), _ARTEFACT, 300, 200),
    "icon_generic": (frozenset({"icon"}), _ARTEFACT, 300, 300),
    "header_order": (frozenset({"header_order"}), _BEHAVIOUR, 250, None),
    "common_text": (_ANY_FAMILY, _ARTEFACT | _BEHAVIOUR, 200, 100),
}
_PRODUCT_ID = re.compile(r"[a-z0-9][a-z0-9.-]{1,62}")
_SIGNATURE_ID = re.compile(r"(?:edge|http|tls|icon|app|js|dns|net|mail)\.[a-z0-9_-]{1,40}\.[a-z0-9._-]{1,80}")
_POLICY = re.compile(r"keep|name_only|format_only|shape:.{1,120}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


# A mark of these says that the client itself is being checked: nothing more is sent to that host.
CHALLENGE_SIGNATURES = frozenset({
    "edge.header.cf-mitigated", "edge.header.aws-waf-challenge", "edge.header.aws-waf-captcha",
})


@dataclass(frozen=True)
class Confirmation:
    """A documented request that confirms a product the scan already suspects."""

    id: str
    product: str
    path: str  # "<random>", or a path the product publishes by default
    headers: tuple[tuple[str, str], ...]
    expect: tuple[str, ...]  # signatures the answer can satisfy
    source: str
    min_level: str | None = None  # what the product has to be known as already
    families: frozenset[str] = frozenset()  # evidence of which one has to be there
    content_type: str = ""  # of a file whose address alone is the mark


CONFIRMATIONS = (
    Confirmation(
        "confirm.akamai.pragma", "akamai", "<random>",
        (("Pragma", "akamai-x-cache-on, akamai-x-get-request-id"),), ("edge.header.x-akamai-request-id",),
        "https://techdocs.akamai.com/edge-diagnostics/docs/pragma-headers"),
    Confirmation(
        "confirm.fastly.debug", "fastly", "<random>", (("Fastly-Debug", "1"),), ("edge.header.fastly-debug",),
        "https://www.fastly.com/documentation/reference/http/http-headers/Fastly-Debug/"),
    Confirmation(
        "confirm.cloudfront.server-timing", "cloudfront", "<random>", (("Pragma", "server-timing"),),
        ("edge.header.cloudfront-server-timing",),
        "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/understanding-response-headers-policies.html"),
    Confirmation(
        "confirm.azure-front-door.debug", "azure-front-door", "<random>", (("X-Azure-DebugInfo", "1"),),
        ("edge.header.afd-debug",),
        "https://learn.microsoft.com/en-us/azure/frontdoor/front-door-http-headers-protocol",
        families=frozenset({"vendor_header", "network"})),
    Confirmation(
        "confirm.cloudflare.trace", "cloudflare", "/cdn-cgi/trace", (), ("edge.path.cf-trace",),
        "https://developers.cloudflare.com/fundamentals/reference/cdn-cgi-endpoint/"),
    Confirmation(
        "confirm.rails.up", "rails", "/up", (), ("app.html.rails-up",),
        "https://github.com/rails/rails/blob/v8.1.0/railties/lib/rails/health_controller.rb", min_level="medium"),
    Confirmation(
        "confirm.laravel.up", "laravel", "/up", (), ("app.html.laravel-up",),
        "https://laravel.com/docs/12.x/deployment#the-health-route", min_level="medium"),
    Confirmation(
        "confirm.spring-boot.actuator", "spring-boot", "/actuator", (), ("app.header.actuator-type",),
        "https://docs.spring.io/spring-boot/reference/actuator/endpoints.html"),
    Confirmation(
        "confirm.spring-security.default-ui", "spring-security", "/default-ui.css", (),
        ("app.asset.spring-default-ui",),
        "https://github.com/spring-projects/spring-security/blob/6.4.0/web/src/main/java/org/springframework/"
        "security/web/authentication/ui/DefaultResourcesFilter.java",
        content_type="text/css"),
    Confirmation(
        "confirm.wordpress.asset", "wordpress", "/wp-includes/js/wp-emoji-release.min.js", (),
        ("app.asset.wordpress",),
        "https://github.com/WordPress/WordPress/blob/6.8/wp-includes/js/wp-emoji-release.min.js",
        content_type="javascript"),
    Confirmation(
        "confirm.joomla.asset", "joomla", "/media/system/js/core.min.js", (), ("app.asset.joomla",),
        "https://github.com/joomla/joomla-cms/blob/5.3.0/build/media_source/system/joomla.asset.json", content_type="javascript"),
    Confirmation(
        "confirm.drupal.asset", "drupal", "/misc/drupal.js", (), ("app.asset.drupal7-core",),
        "https://git.drupalcode.org/project/drupal/-/blob/7.103/misc/drupal.js", content_type="javascript"),
)


class ServerCatalogError(ValueError):
    """The packaged catalogue cannot be used."""


@dataclass(frozen=True)
class Product:
    id: str
    name: str
    vendor: str
    categories: tuple[str, ...]
    layer: str
    family_of: tuple[str, ...] = ()
    implies: tuple[str, ...] = ()

    @property
    def slot(self) -> str:
        return self.categories[0]


@dataclass(frozen=True)
class Matcher:
    """One ``match`` object. ``field`` is set when a nested match looks at another field."""

    type: str
    data: Mapping[str, Any]
    field: str | None = None
    parts: tuple[Matcher, ...] = ()

    @cached_property
    def pattern(self) -> re.Pattern[str]:
        return re.compile(self.data["pattern"], re.ASCII)

    @cached_property
    def literal(self) -> tuple[str, bool]:
        """Fixed text every match starts with, and whether its case is ignored."""
        return leading_literal(self.data["pattern"])

    def walk(self) -> Iterator[Matcher]:
        yield self
        for part in self.parts:
            yield from part.walk()


@dataclass(frozen=True)
class Conditions:
    statuses: frozenset[int] = frozenset()
    status_classes: frozenset[int] = frozenset()
    max_body_bytes: int | None = None
    present: tuple[tuple[str, Matcher | None], ...] = ()
    absent: tuple[tuple[str, Matcher | None], ...] = ()


@dataclass(frozen=True)
class Signature:
    id: str
    field: str
    matcher: Matcher
    supports: tuple[tuple[str, str, int], ...]  # product, layer, weight; empty once the product ended
    family: str
    kind: str
    value_policy: str
    conditions: Conditions
    versions: Mapping[str, str | None] | None
    notes: tuple[str, ...]
    verified: bool
    weight_class: str
    needs_body: bool = False


@dataclass
class AddressSet:
    """Sorted, disjoint address ranges of one provider."""

    retrieved: str
    # Sets that win an address both have: every address of Amazon S3 is also listed for Amazon.
    narrower: tuple[str, ...] = ()
    starts: dict[int, list[int]] = field(default_factory=dict)
    ends: dict[int, list[int]] = field(default_factory=dict)

    def __contains__(self, address: str) -> bool:
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            return False
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped is not None:
            parsed = parsed.ipv4_mapped  # how a socket for both versions names an IPv4 peer
        starts = self.starts.get(parsed.version, [])
        index = bisect.bisect_right(starts, int(parsed)) - 1
        return index >= 0 and int(parsed) <= self.ends[parsed.version][index]


@dataclass(frozen=True)
class Catalog:
    version: str
    digest: str
    products: Mapping[str, Product]
    signatures: Mapping[str, Signature]
    by_field: Mapping[str, tuple[Signature, ...]]
    ranges: Mapping[str, AddressSet]
    txt_services: Mapping[str, Mapping[str, Any]]
    takeover_services: tuple[Mapping[str, Any], ...]

    @cached_property
    def family_of(self) -> dict[str, tuple[str, ...]]:
        return {name: product.family_of for name, product in self.products.items()}

    @cached_property
    def html_names(self) -> dict[str, frozenset[str]]:
        """The ``meta`` and attribute names worth reading from a page."""
        used = [name for signature in self.signatures.values() for name in fields_of(signature)]
        return {
            kind: frozenset(name.partition(":")[2].lower() for name in used if name.startswith(kind + ":"))
            for kind in ("html_meta", "html_attr")
        }

    def in_range(self, name: str, address: str) -> bool:
        """Whether an address belongs to a set, and not to a narrower one."""
        chosen = self.ranges[name]
        return address in chosen and not any(address in self.ranges[other] for other in chosen.narrower)

    def knows_header(self, name: str) -> bool:
        return f"header:{name}" in self.by_field or name in KEPT_HEADERS


def fields_of(signature: Signature) -> set[str]:
    """Every field a signature looks at, nested matches and conditions included."""
    found = {signature.field}
    found.update(part.field for part in signature.matcher.walk() if part.field)
    for name, matcher in (*signature.conditions.present, *signature.conditions.absent):
        found.add(name)
        if matcher is not None:
            found.update(part.field for part in matcher.walk() if part.field)
    return found


def leading_literal(pattern: str) -> tuple[str, bool]:
    ignore_case = pattern.startswith("(?i)")
    text = pattern[4:] if ignore_case else pattern
    text = re.sub(r"^(?:\^|\\b)+", "", text)
    literal, index = "", 0
    while index < len(text):
        char, size = text[index], 1
        if char == "\\":
            escape = text[index + 1 : index + 2]
            if escape == "x":
                char, size = chr(int(text[index + 2 : index + 4], 16)), 4
            elif escape in {"n", "r", "t"}:
                char, size = {"n": "\n", "r": "\r", "t": "\t"}[escape], 2
            elif escape and not escape.isalnum():
                char, size = escape, 2
            else:
                break
        elif char in "^$.|?*+()[]{}":
            break
        if text[index + size : index + size + 1] in {"?", "*", "{"}:
            break
        literal += char
        index += size
        if text[index : index + 1] == "+":
            break
    # An alternative at the top level does not start with this text.
    return ("" if _has_top_level_choice(text) else literal), ignore_case


def _has_top_level_choice(text: str) -> bool:
    depth, in_class, index = 0, False, 0
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
            index += text[index + 1 : index + 2] == "]" or 2 * (text[index + 1 : index + 3] == "^]")
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "|" and depth == 0:
            return True
        index += 1
    return False


def _refuse(reason: str) -> ServerCatalogError:
    return ServerCatalogError(f"server catalogue: {reason}")


def _pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise _refuse("duplicate key")
    return found


def _document(name: str, content: bytes, key: str) -> Any:
    try:
        document = json.loads(content.decode("utf-8"), object_pairs_hook=_pairs)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise _refuse(f"{name} is not valid JSON") from error
    if type(document) is not dict or set(document) != {"schema", key} or document["schema"] != CATALOG_SCHEMA:
        raise _refuse(f"{name} has an unexpected shape")
    return document[key]


def _strings(value: object, what: str) -> tuple[str, ...]:
    if type(value) is not list or any(type(item) is not str for item in value) or len(set(value)) != len(value):
        raise _refuse(f"{what} is not a list of distinct strings")
    return tuple(value)


def _products(document: object) -> dict[str, Product]:
    if type(document) is not dict:
        raise _refuse("products is not an object")
    layers, categories = set(get_args(ServerLayer)), set(get_args(ServerCategory))
    products = {}
    for identifier, entry in document.items():
        if not _PRODUCT_ID.fullmatch(identifier) or type(entry) is not dict or set(entry) != {
                "name", "vendor", "categories", "layer", "family_of", "implies"}:
            raise _refuse(f"product {identifier!r} is malformed")
        product = Product(
            identifier, entry["name"], entry["vendor"], _strings(entry["categories"], identifier),
            entry["layer"], _strings(entry["family_of"], identifier), _strings(entry["implies"], identifier),
        )
        if type(product.name) is not str or not product.name or type(product.vendor) is not str:
            raise _refuse(f"product {identifier} has no name")
        if not product.categories or not set(product.categories) <= categories or product.layer not in layers:
            raise _refuse(f"product {identifier} has an unknown category or layer")
        products[identifier] = product
    for product in products.values():
        if unknown := {*product.family_of, *product.implies} - set(products):
            raise _refuse(f"product {product.id} names unregistered {sorted(unknown)}")
        first = set(product.implies)
        second = {name for one in first for name in products[one].implies}
        third = {name for two in second for name in products[two].implies}
        if third or product.id in first | second:
            raise _refuse(f"product {product.id} implies a cycle or more than two steps")
    return products


def field_is_known(name: str) -> bool:
    kind, colon, detail = name.partition(":")
    if not colon:
        return name in PLAIN_FIELDS
    closed = {"script": SCRIPT_KINDS, "protocol": PROTOCOL_PROBES, "method": METHOD_PROBES,
              "certificate": CERTIFICATE_ITEMS, "dns": DNS_TYPES}.get(kind)
    return kind in NAMED_FIELDS and bool(detail) and (closed is None or detail in closed) and (
        kind != "header" or detail == detail.lower())


def _matcher(value: object, where: str, depth: int = 0) -> Matcher:
    if type(value) is not dict or value.get("type") not in MATCH_KEYS:
        raise _refuse(f"{where}: unknown match")
    kind = value["type"]
    own = value.get("field") if depth else None
    if set(value) - {"type", *({"field"} if depth else ())} != MATCH_KEYS[kind]:
        raise _refuse(f"{where}: match keys")
    if own is not None and not field_is_known(own):
        raise _refuse(f"{where}: unknown field {own!r}")
    parts: tuple[Matcher, ...] = ()
    if "of" in value:
        if depth > 1 or type(value["of"]) is not list or len(value["of"]) < 2:
            raise _refuse(f"{where}: nested match")
        parts = tuple(_matcher(item, where, depth + 1) for item in value["of"])
    if kind == "regex" and type(value["pattern"]) is not str:
        raise _refuse(f"{where}: pattern")
    return Matcher(kind, value, own, parts)


def _conditions(value: object, where: str) -> Conditions:
    if type(value) is not dict or set(value) != CONDITION_KEYS:
        raise _refuse(f"{where}: condition keys")

    def numbers(key: str, low: int, high: int) -> frozenset[int]:
        items = value[key] or []
        if type(items) is not list or any(type(item) is not int or not low <= item <= high for item in items):
            raise _refuse(f"{where}: {key}")
        return frozenset(items)

    def required(key: str) -> tuple[tuple[str, Matcher | None], ...]:
        found = []
        if type(value[key]) is not list:
            raise _refuse(f"{where}: {key}")
        for item in value[key]:
            if type(item) is not dict or set(item) != {"field", "match"} or not field_is_known(str(item["field"])):
                raise _refuse(f"{where}: {key}")
            found.append((item["field"], None if item["match"] is None else _matcher(item["match"], where)))
        return tuple(found)

    limit = value["max_body_bytes"]
    if limit is not None and (type(limit) is not int or limit <= 0):
        raise _refuse(f"{where}: max_body_bytes")
    return Conditions(
        numbers("statuses", 100, 999), numbers("status_classes", 1, 5), limit,
        required("requires_present"), required("requires_absent"),
    )


def _signature(entry: object, products: Mapping[str, Product], ranges: Mapping[str, AddressSet]) -> Signature:
    if type(entry) is not dict or set(entry) != SIGNATURE_KEYS:
        raise _refuse(f"signature keys of {entry.get('id') if isinstance(entry, dict) else entry!r}")
    where = str(entry["id"])
    if not _SIGNATURE_ID.fullmatch(where) or not field_is_known(str(entry["field"])):
        raise _refuse(f"{where}: identifier or field")
    limits = WEIGHT_CLASSES.get(entry["weight_class"])
    if limits is None or entry["family"] not in limits[0] or entry["kind"] not in limits[1]:
        raise _refuse(f"{where}: weight class, family and kind do not belong together")
    if entry["kind"] not in get_args(ServerEvidenceKind) or entry["status"] not in {"verified", "secondary"}:
        raise _refuse(f"{where}: kind or status")
    limit = limits[2] if entry["status"] == "verified" else limits[3]
    supports = []
    for item in entry["supports"]:
        if type(item) is not dict or set(item) != {"product", "layer", "weight"}:
            raise _refuse(f"{where}: supports")
        if item["product"] not in products or item["layer"] not in get_args(ServerLayer):
            raise _refuse(f"{where}: unregistered product or layer")
        if type(item["weight"]) is not int or limit is None or not 1 <= item["weight"] <= limit:
            raise _refuse(f"{where}: weight over the limit of its class")
        supports.append((item["product"], item["layer"], item["weight"]))
    if not supports or len({item[:2] for item in supports}) != len(supports):
        raise _refuse(f"{where}: supports")
    versions = entry["versions"]
    if versions is not None and (len(supports) != 1 or type(versions) is not dict or set(versions) not in (
            {"group"}, {"minimum", "maximum_exclusive"})):
        raise _refuse(f"{where}: versions")
    policy = entry["value_policy"]
    if type(policy) is not str or not _POLICY.fullmatch(policy):
        raise _refuse(f"{where}: value policy")
    if versions is not None and "group" in versions and policy != "keep":
        raise _refuse(f"{where}: a version is read from a kept value")
    if entry["source_licence"] not in LICENCES or not set(_strings(entry["notes"], where)) <= SIGNATURE_NOTES:
        raise _refuse(f"{where}: licence or notes")
    ended = entry["valid_until"]
    if ended is not None and (type(ended) is not str or not _DATE.fullmatch(ended)):
        raise _refuse(f"{where}: valid_until")
    matcher = _matcher(entry["match"], where)
    if matcher.type == "ip_range" and matcher.data["set"] not in ranges:
        raise _refuse(f"{where}: unknown address set")
    signature = Signature(
        id=where, field=entry["field"], matcher=matcher,
        # Never compared with today: the same response must give the same report on any day.
        supports=() if ended is not None and ended[:7] < CATALOG_VERSION[:7].replace(".", "-") else tuple(supports),
        family=entry["family"], kind=entry["kind"], value_policy=policy,
        conditions=_conditions(entry["conditions"], where), versions=versions, notes=tuple(entry["notes"]),
        verified=entry["status"] == "verified", weight_class=entry["weight_class"],
    )
    needs_body = signature.conditions.max_body_bytes is not None or any(
        name.partition(":")[0] in BODY_FIELDS for name in fields_of(signature))
    return Signature(**{**signature.__dict__, "needs_body": needs_body})


def _address_sets(document: object) -> dict[str, AddressSet]:
    if type(document) is not dict:
        raise _refuse("address sets")
    found = {}
    for name, entry in document.items():
        if type(entry) is not dict or set(entry) != {
                "source", "source_licence", "retrieved", "narrower", "prefixes"}:
            raise _refuse(f"address set {name}")
        addresses = AddressSet(entry["retrieved"], _strings(entry["narrower"], name))
        if not set(addresses.narrower) <= set(document) - {name}:
            raise _refuse(f"address set {name} names an unknown set")
        try:
            networks = [ipaddress.ip_network(prefix) for prefix in entry["prefixes"]]
        except (TypeError, ValueError) as error:
            raise _refuse(f"address set {name}") from error
        for version in (4, 6):
            spans = sorted((int(n.network_address), int(n.broadcast_address)) for n in networks if n.version == version)
            starts: list[int] = []
            ends: list[int] = []
            for start, end in spans:
                if ends and start <= ends[-1] + 1:
                    ends[-1] = max(ends[-1], end)
                else:
                    starts.append(start)
                    ends.append(end)
            addresses.starts[version], addresses.ends[version] = starts, ends
        found[name] = addresses
    return found


def catalog_digest(contents: Mapping[str, bytes]) -> str:
    digest = hashlib.sha256()
    for name in sorted(contents):
        digest.update(f"{name}\0{len(contents[name])}\0".encode())
        digest.update(contents[name])
    return digest.hexdigest()


def read_catalog_files() -> dict[str, bytes]:
    root = files("bundleInspector.core.server_info") / "data"
    contents = {}
    for name in DATA_FILES:
        content = (root / name).read_bytes()
        if len(content) > (MAX_RANGES_BYTES if name == "network_ranges.json" else MAX_FILE_BYTES):
            raise _refuse(f"{name} is too large")
        contents[name] = content
    return contents


def parse_catalog(contents: Mapping[str, bytes]) -> Catalog:
    """Build the catalogue from file contents; anything unexpected is refused as a whole."""
    products = _products(_document("products.json", contents["products.json"], "products"))
    ranges = _address_sets(_document("network_ranges.json", contents["network_ranges.json"], "sets"))
    signatures: dict[str, Signature] = {}
    by_field: dict[str, list[Signature]] = {}
    for name in SIGNATURE_FILES:
        for entry in _document(name, contents[name], "signatures"):
            signature = _signature(entry, products, ranges)
            if signature.id in signatures:
                raise _refuse(f"{signature.id} is listed twice")
            signatures[signature.id] = signature
            by_field.setdefault(signature.field, []).append(signature)
    services = _document("txt_services.json", contents["txt_services.json"], "services")
    takeover = _document("takeover_services.json", contents["takeover_services.json"], "services")
    if type(services) is not dict or type(takeover) is not list:
        raise _refuse("service lists")
    return Catalog(
        version=CATALOG_VERSION, digest=catalog_digest(contents)[:16], products=products,
        signatures=signatures, by_field={name: tuple(entries) for name, entries in by_field.items()},
        ranges=ranges, txt_services=services, takeover_services=tuple(takeover),
    )


@lru_cache(maxsize=1)
def load_catalog() -> Catalog:
    """The packaged catalogue, read once and only when a scan first needs it."""
    contents = read_catalog_files()
    if catalog_digest(contents) != CATALOG_SHA256:
        raise _refuse("the data files differ from CATALOG_SHA256")
    return parse_catalog(contents)
