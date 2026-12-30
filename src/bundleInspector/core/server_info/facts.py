"""Observed response facts and their bounded, order-independent store."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from bundleInspector.core.server_info.catalog import KEPT_HEADERS
from bundleInspector.core.text_decode import has_surrogate_code_point

STATE_VERSION = 1
# Answered by the server that ends the connection, before it hands anything on.
FRONT_STATUSES = frozenset({400, 414, 431, 501, 505})
MAX_SERVER_HOSTS = 64
MAX_FACTS_PER_HOST = 256
MAX_FACTS_TOTAL = 4096
MAX_VALUE_CHARS = 256
MAX_ATTEMPTED_HOSTS = 256
MAX_DROPPED_HOSTS = 4096
MAX_COUNT = 9999
MAX_RESPONSES = 1_000_000_000
MAX_SAN_SAMPLE = 32
BODY_KINDS = frozenset({"body_marker", "title", "html_meta", "html_attr", "asset_path"})
FACT_KINDS = BODY_KINDS | {
    "header", "header_name", "header_set", "header_order", "header_size", "cookie_name", "cookie_shape",
    "derived_name", "status_line", "body_template", "validator", "http_version", "certificate",
    "peer_address", "script", "dns", "probe",
}
# Not matched by the catalogue, or only together with others, but worth more than a name when a limit
# is reached.
_NEEDED = frozenset({"http_version", "peer_address", "body_template", "header_size", "probe"})
_SECOND_LEVEL = frozenset({"ac", "co", "com", "edu", "go", "gov", "gob", "ne", "net", "or", "org"})
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\ud800-\udfff]")
TLS_KEYS = ("fingerprint", "verified", "version", "cipher", "alpn", "issuer", "subject", "san_count", "san_sample")


def clean_text(value: object, limit: int = MAX_VALUE_CHARS) -> tuple[str, bool]:
    """Printable, UTF-8-safe text of a server-controlled value, cut to ``limit``."""
    source = str(value)
    text = source[: limit * 4]
    if has_surrogate_code_point(text):
        # A valid pair is one character; what stays alone is written out below.
        text = text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")
    text = _UNSAFE.sub(lambda match: f"\\u{{{ord(match.group()):04X}}}", text)
    return text[:limit], len(text) > limit or len(source) > limit * 4


def sample_url(url: str) -> str:
    """The URL without credentials, query and fragment: none of them belongs in a report."""
    parts = urlsplit(url)
    host = parts.netloc.rpartition("@")[2]
    return clean_text(urlunsplit((parts.scheme, host, parts.path or "/", "", "")), 512)[0]


def is_registry(name: str) -> bool:
    """Whether names are sold directly under this one, as far as its form tells."""
    labels = name.split(".")
    return len(labels) < 2 or (len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _SECOND_LEVEL)


def site_of(host: str) -> str:
    """The part of a name one organization owns; without a public list this is close enough to
    decide whether two hosts are unrelated."""
    labels = host.split(".")
    return ".".join(labels[-3:] if is_registry(".".join(labels[-2:])) else labels[-2:])


FactKey = tuple[str, str, str, bool, bool, tuple[str, ...]]


@dataclass
class ServerFact:
    origin: str
    kind: str
    field: str
    value: str
    lanes: set[str] = dataclass_field(default_factory=set)
    status_classes: set[int] = dataclass_field(default_factory=set)
    sample_url: str = ""
    sample_status: int | None = None
    several_urls: bool = False
    signatures: tuple[str, ...] = ()  # sorted; the signatures this value matched
    block_page: bool = False
    front_status: bool = False
    truncated: bool = False
    order_reliable: bool = True
    authenticated: bool = False
    count: int = 1

    def key(self) -> FactKey:
        return (self.kind, self.field, self.value, self.block_page, self.front_status, self.signatures)

    def to_state(self) -> dict[str, Any]:
        return {
            "origin": self.origin, "kind": self.kind, "field": self.field, "value": self.value,
            "lanes": sorted(self.lanes), "status_classes": sorted(self.status_classes),
            "sample_url": self.sample_url, "sample_status": self.sample_status,
            "several_urls": self.several_urls, "signatures": list(self.signatures),
            "block_page": self.block_page, "front_status": self.front_status,
            "truncated": self.truncated, "order_reliable": self.order_reliable,
            "authenticated": self.authenticated, "count": self.count,
        }


def _invalid() -> ValueError:
    return ValueError("invalid server info state")


def _texts(value: object, count: int, length: int) -> list[str]:
    if type(value) is not list or len(value) > count or any(
            type(item) is not str or len(item) > length for item in value):
        raise _invalid()
    return value


_FACT_TEXTS = {"origin": 512, "kind": 32, "field": 256, "value": MAX_VALUE_CHARS, "sample_url": 512}
_FACT_FLAGS = ("several_urls", "block_page", "front_status", "truncated", "order_reliable", "authenticated")
_FACT_KEYS = {*_FACT_TEXTS, *_FACT_FLAGS, "lanes", "status_classes", "sample_status", "signatures", "count"}


def fact_from_state(value: object) -> ServerFact:
    """A fact of an untrusted checkpoint; anything unexpected is refused."""
    if type(value) is not dict or set(value) != _FACT_KEYS:
        raise _invalid()
    if any(type(value[name]) is not str or len(value[name]) > limit for name, limit in _FACT_TEXTS.items()):
        raise _invalid()
    if value["kind"] not in FACT_KINDS or any(type(value[name]) is not bool for name in _FACT_FLAGS):
        raise _invalid()
    status, classes = value["sample_status"], value["status_classes"]
    if type(value["count"]) is not int or not 1 <= value["count"] <= MAX_COUNT:
        raise _invalid()
    if status is not None and (type(status) is not int or not 100 <= status <= 999):
        raise _invalid()
    if type(classes) is not list or len(classes) > 9 or any(
            type(item) is not int or not 1 <= item <= 9 for item in classes):
        raise _invalid()
    return ServerFact(**{
        **value, "lanes": set(_texts(value["lanes"], 16, 32)), "status_classes": set(classes),
        "signatures": tuple(sorted(set(_texts(value["signatures"], 64, 128)))),
    })


def _tls_from_state(value: object) -> dict[str, Any]:
    if type(value) is not dict or set(value) != set(TLS_KEYS):
        raise _invalid()
    for name in TLS_KEYS:
        item = value[name]
        if name == "verified" and type(item) is bool:
            continue
        if name == "san_count" and type(item) is int and 0 <= item <= MAX_COUNT:
            continue
        if name == "san_sample":
            _texts(item, MAX_SAN_SAMPLE, MAX_VALUE_CHARS)
            continue
        if item is not None and (type(item) is not str or len(item) > MAX_VALUE_CHARS):
            raise _invalid()
        if name in {"verified", "san_count"}:
            raise _invalid()
    return dict(value)


def _tls_rank(tls: dict[str, Any]) -> tuple[bool, tuple[str, ...]]:
    return not tls["verified"], tuple(str(tls[name] or "") for name in TLS_KEYS if name != "verified")


class HostFacts:
    def __init__(self) -> None:
        self.facts: dict[FactKey, ServerFact] = {}
        self.responses: dict[str, int] = {}
        self.tls: dict[str, Any] | None = None
        self.dropped = 0  # observations of facts over the limit
        # Worst fact last. Sorting on insertion keeps a flood of values cheap (the hooks run on the
        # event loop); searching for the worst fact each time took seconds.
        self._order: list[tuple[int, FactKey]] = []

    def add(self, fact: ServerFact) -> None:
        known = self.facts.get(fact.key())
        if known is not None:
            _join(known, fact)
            return
        self.facts[fact.key()] = fact
        bisect.insort(self._order, fact_rank(fact))
        if len(self.facts) > MAX_FACTS_PER_HOST:
            self.dropped += self.facts.pop(self._order.pop()[1]).count


def fact_rank(fact: ServerFact) -> tuple[int, FactKey]:
    """Only properties that never change: a count would make the result depend on the order."""
    if fact.signatures or fact.kind in _NEEDED:
        return 0, fact.key()
    return (1 if fact.kind == "header" and fact.field in KEPT_HEADERS else 2), fact.key()


def _join(known: ServerFact, fact: ServerFact) -> None:
    known.lanes |= fact.lanes
    known.status_classes |= fact.status_classes
    known.several_urls = known.several_urls or fact.several_urls or fact.sample_url != known.sample_url
    known.count = min(known.count + fact.count, MAX_COUNT)
    known.order_reliable = known.order_reliable or fact.order_reliable
    known.authenticated = known.authenticated and fact.authenticated
    known.truncated = known.truncated or fact.truncated
    if (fact.sample_url, fact.sample_status or 0) < (known.sample_url, known.sample_status or 0):
        known.sample_url, known.sample_status = fact.sample_url, fact.sample_status


class FactStore:
    """Facts per origin. What stays under a limit never depends on the arrival order.

    The limit over all origins is applied when the facts are read (``kept``), not when one arrives:
    an origin that is dropped later would otherwise have pushed out facts of the ones that stay.
    """

    def __init__(self) -> None:
        self.hosts: dict[str, HostFacts] = {}
        self.dropped_hosts: set[str] = set()
        self.seeds: set[str] = set()
        self.attempted: set[str] = set()

    def _host_rank(self, origin: str) -> tuple[bool, str]:
        return (origin not in self.seeds, origin)

    def host(self, origin: str) -> HostFacts | None:
        found = self.hosts.get(origin)
        if found is None:
            if len(self.hosts) >= MAX_SERVER_HOSTS:
                worst = max(self.hosts, key=self._host_rank)
                if self._host_rank(origin) > self._host_rank(worst):
                    self._drop_host(origin)
                    return None
                del self.hosts[worst]
                self._drop_host(worst)
            found = self.hosts[origin] = HostFacts()
        return found

    def _drop_host(self, origin: str) -> None:
        if len(self.dropped_hosts) < MAX_DROPPED_HOSTS:
            self.dropped_hosts.add(origin)

    def attempt(self, host: str) -> None:
        self.attempted.add(host)
        if len(self.attempted) > MAX_ATTEMPTED_HOSTS:
            self.attempted.remove(max(self.attempted))

    def response(self, origin: str, status: int) -> None:
        host = self.host(origin)
        if host is not None:
            name = f"{min(max(status // 100, 1), 9)}xx"
            host.responses[name] = min(host.responses.get(name, 0) + 1, MAX_RESPONSES)

    def add_tls(self, origin: str, tls: dict[str, Any]) -> None:
        """Keep one connection: a verified one first, then the smallest, whichever came first."""
        host = self.host(origin)
        if host is None:
            return
        known, host.tls = host.tls, tls if host.tls is None or _tls_rank(tls) < _tls_rank(host.tls) else host.tls
        if known is not None and known["fingerprint"] == tls["fingerprint"] and "h2" in (known["alpn"], tls["alpn"]):
            # The scan itself offers HTTP/1.1 only; a probe that offered both saw more of the same server.
            host.tls = {**host.tls, "alpn": "h2"}

    def add(self, fact: ServerFact) -> None:
        host = self.host(fact.origin)
        if host is not None:
            host.add(fact)

    def kept(self) -> tuple[dict[str, list[ServerFact]], dict[str, int]]:
        """The facts within the limit over all origins, and what each origin lost to both limits."""
        ranked = sorted(
            (rank, origin, key) for origin, host in self.hosts.items()
            for rank, key in map(fact_rank, host.facts.values())
        )
        facts: dict[str, list[ServerFact]] = {origin: [] for origin in sorted(self.hosts)}
        lost = {origin: self.hosts[origin].dropped for origin in facts}
        for index, (_, origin, key) in enumerate(ranked):
            fact = self.hosts[origin].facts[key]
            if index < MAX_FACTS_TOTAL:
                facts[origin].append(fact)
            else:
                lost[origin] += fact.count
        for found in facts.values():
            found.sort(key=ServerFact.key)
        return facts, {origin: count for origin, count in lost.items() if count}

    def to_state(self) -> dict[str, Any]:
        hosts = sorted(self.hosts.items())
        facts, lost = self.kept()
        return {
            "facts": [fact.to_state() for found in facts.values() for fact in found],
            "responses": {origin: dict(sorted(host.responses.items())) for origin, host in hosts},
            "tls": {origin: host.tls for origin, host in hosts if host.tls is not None},
            "attempted": sorted(self.attempted),
            "dropped": {"facts": lost, "hosts": sorted(self.dropped_hosts)},
        }

    def restore(self, state: dict[str, Any]) -> None:
        facts, responses, tls, dropped = (state[name] for name in ("facts", "responses", "tls", "dropped"))
        if type(facts) is not list or len(facts) > MAX_FACTS_TOTAL:
            raise _invalid()
        restored: dict[str, HostFacts] = {}
        for item in facts:
            fact = fact_from_state(item)
            host = restored.setdefault(fact.origin, HostFacts())
            if fact.key() in host.facts or len(host.facts) >= MAX_FACTS_PER_HOST:
                raise _invalid()
            host.add(fact)
        if any(type(item) is not dict for item in (responses, tls, dropped)) or set(dropped) != {"facts", "hosts"}:
            raise _invalid()
        for origin, counts in responses.items():
            if type(counts) is not dict or any(
                    not re.fullmatch(r"[1-9]xx", str(name)) or type(count) is not int
                    or not 0 <= count <= MAX_RESPONSES for name, count in counts.items()):
                raise _invalid()
            restored.setdefault(origin, HostFacts()).responses = dict(counts)
        for origin, value in tls.items():
            restored.setdefault(origin, HostFacts()).tls = _tls_from_state(value)
        if type(dropped["facts"]) is not dict:
            raise _invalid()
        for origin, count in dropped["facts"].items():
            if type(count) is not int or count < 0:
                raise _invalid()
            restored.setdefault(origin, HostFacts()).dropped = count
        if len(restored) > MAX_SERVER_HOSTS or any(type(name) is not str or len(name) > 512 for name in restored):
            raise _invalid()
        self.dropped_hosts = set(_texts(dropped["hosts"], MAX_DROPPED_HOSTS, 512))
        self.attempted = set(_texts(state["attempted"], MAX_ATTEMPTED_HOSTS, 253))
        self.hosts = restored
