"""Building and merging ``Report.server_info``."""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from typing import Any, TypeVar, get_args
from urllib.parse import urlsplit

from bundleInspector.config import SERVER_PROBE_GROUPS
from bundleInspector.core.server_info.catalog import Catalog, Signature, load_catalog
from bundleInspector.core.server_info.cookies import INTERNAL_ADDRESS_SHAPES
from bundleInspector.core.server_info.facts import (
    BODY_KINDS,
    MAX_COUNT,
    MAX_SAN_SAMPLE,
    MAX_SERVER_HOSTS,
    HostFacts,
    ServerFact,
    site_of,
)
from bundleInspector.core.server_info.fusion import CLAIMED, EXCLUSIVE_SLOTS, Item, Verdict, fuse
from bundleInspector.core.server_info.matching import evidence_of, joint_signatures, matched_groups
from bundleInspector.core.server_info.response_facts import REMAPPED_SERVER, comparable
from bundleInspector.core.server_info.state import (
    MAX_CANDIDATES,
    MAX_DOMAINS,
    REASONS,
    SCAN_ROW,
    ServerInfoState,
)
from bundleInspector.core.server_info.versions import VersionClaim, VersionResult, resolve_version
from bundleInspector.storage.models import (
    OriginCandidate,
    ServerAddress,
    ServerDomain,
    ServerEvidence,
    ServerHost,
    ServerInfoCounts,
    ServerInfoDropped,
    ServerInfoReport,
    ServerLayer,
    ServerNote,
    ServerProbeRecord,
    ServerProduct,
    ServerTls,
    ServerVersion,
)

MAX_EVIDENCE_PER_HOST = 128
MAX_PRODUCTS_PER_HOST = 48
MAX_HEADER_NAMES_PER_HOST = 96
MAX_ADDRESSES_PER_HOST = 8
MAX_SERVER_INFO_BYTES = 1024 * 1024
MAX_HEADER_PRODUCTS = 8
MAX_UNRELATED_SERVERS = 3
INCONSISTENT_SCORE = 300
_LAYERS = {name: index for index, name in enumerate(get_args(ServerLayer))}
_LEVELS = ("low", "medium", "high", "confirmed")
# What a fork shares with its base: alone it names the family, not the product.
_INHERITED = frozenset({
    "validator", "h2_settings", "header_order", "tls", "protocol", "status_line", "byterange",
})
# Never part of a static copy of a site: only the running product sends these.
_LIVE_KINDS = frozenset({
    "header", "header_name", "header_set", "cookie_name", "cookie_shape", "derived_name", "status_line",
})
_ERROR_PAGES = frozenset({"parser_error_page", "app_error_page", "block_page"})
_TLS_KINDS = frozenset({"certificate"})
# Probes of the connection itself: a device that opens it answers them in place of the server.
_TLS_LANES = frozenset({"probe_tls", "probe_h2", "probe_tls_anomaly"})
# What only the end of a connection shows. Behind a CDN that is the CDN, whatever server it is made of.
_CONNECTION_FAMILIES = frozenset({"h2_settings", "header_order", "protocol", "tls"})
_CONNECTION_LANES = frozenset({"probe_rawhttp", "probe_h2", "probe_tls_anomaly"})
WAF_FIELD, WAF_SIGNATURE = "waf", "edge.behaviour.differential"
# Results of that comparison that mean: something reads the content of requests.
_FILTERING = ("words", "differs")
_FILTER_SLOTS = frozenset({"waf", "bot_protection"})
# Questions with one answer: two answers mean that several servers share the address.
_ONE_ANSWER = frozenset({"alpn_reply", "sni_reply", "h2_settings", "protocol", "method"})
_CONNECTION_SLOTS = frozenset({"web_server", "app_server", "reverse_proxy", "load_balancer"})
# Two products that leave the same mark, and the signatures of that mark. Where other evidence knows
# one of the two, the mark is its own and says nothing about the other.
_SHARED_MARKS: tuple[tuple[frozenset[str], frozenset[str]], ...] = (
    (frozenset({"rhymix", "xpressengine"}), frozenset({"js.global.xe-vid", "js.global.xe-shared"})),
    (frozenset({"react-router", "remix"}), frozenset({"app.header.react-router-reload"})),
    (frozenset({"svelte", "vue"}), frozenset({"app.html.vue3-fragment"})),
    (frozenset({"aspnet-core", "aspnet-mvc"}), frozenset({"app.html.antiforgery-field"})),
    (frozenset({"flask", "starlette"}), frozenset({"app.shape.itsdangerous"})),
)


def _signature_of(evidence: ServerEvidence, catalog: Catalog) -> Signature | None:
    return catalog.signatures.get(evidence.signature_id)


def _catalog_field(evidence: ServerEvidence, signature: Signature) -> str:
    """The catalogue field an evidence entry was compared as."""
    kind, _, name = evidence.field.partition(":")
    if evidence.field == f"header:{REMAPPED_SERVER}" or kind in {"body_marker", "certificate"}:
        return signature.field
    return f"{kind}:{name}" if name else kind


# --- products -----------------------------------------------------------------------------------


def _version(evidence: Iterable[ServerEvidence], product: str, catalog: Catalog) -> VersionResult | None:
    claims = []
    for entry in evidence:
        signature = _signature_of(entry, catalog)
        # An implied product has versions of its own, so only the one the signature names counts.
        if signature is None or signature.versions is None or not any(
                named == product for named, _, _ in signature.supports):
            continue
        weight = signature.supports[0][2]
        group = signature.versions.get("group")
        if group:
            text = matched_groups(signature, _catalog_field(entry, signature), entry.value).get(group, "")
            if text:
                claims.append(VersionClaim(entry.kind, weight, signature.id, text))
        elif "minimum" in signature.versions:
            claims.append(VersionClaim(
                entry.kind, weight, signature.id, minimum=signature.versions["minimum"],
                maximum_exclusive=signature.versions["maximum_exclusive"]))
    return resolve_version(claims)


def _outermost_cdn(evidence: Iterable[ServerEvidence], catalog: Catalog) -> str | None:
    """The CDN the client talks to, if something other than the CDNs' own headers tells."""
    network: set[str] = set()
    server: set[str] = set()
    last_via: set[str] = set()
    for entry in evidence:
        named = {item.product_id for item in entry.supports
                 if item.product_id in catalog.products and catalog.products[item.product_id].slot == "cdn"}
        if entry.family in {"network", "dns"}:
            network |= named
        elif entry.field == "header:server":
            server |= named
        elif entry.field == "header:via":
            # The last member is the closest to the client.
            for piece in reversed(comparable("header:via", entry.value)):
                found = {
                    product for signature in catalog.by_field.get("header:via", ())
                    for product, _, _ in signature.supports
                    if catalog.products[product].slot == "cdn"
                    and signature.matcher.type == "regex" and signature.matcher.pattern.fullmatch(piece)
                }
                if found:
                    last_via |= found
                    break
    return next((next(iter(names)) for names in (network, last_via, server) if len(names) == 1), None)


def _is_family_only(own: Sequence[ServerEvidence], product: str, catalog: Catalog) -> bool:
    has_forks = bool(catalog.products[product].family_of)

    def names_family(entry: ServerEvidence) -> bool:
        signature = _signature_of(entry, catalog)
        return (has_forks and entry.family in _INHERITED) or (
            signature is not None and "family_only" in signature.notes)

    return all(map(names_family, own))


def _is_content_only(own: Sequence[ServerEvidence], catalog: Catalog) -> bool:
    if any(entry.field.partition(":")[0] in _LIVE_KINDS or entry.family in _ERROR_PAGES for entry in own):
        return False
    return any(
        "content_only" in signature.notes for entry in own
        if (signature := _signature_of(entry, catalog)) is not None)


def _conflicting_icons(verdicts: Mapping[tuple[str, str], Verdict], by_id: Mapping[str, ServerEvidence],
                       catalog: Catalog) -> set[tuple[str, str]]:
    """Products known by their icon alone while the page itself names another vendor's product."""
    found: set[tuple[str, str]] = set()
    for key, verdict in verdicts.items():
        if set(verdict.families) != {"icon"}:
            continue
        product = catalog.products[key[1]]
        for other, rival in verdicts.items():
            named = catalog.products[other[1]]
            if (other != key and named.slot == product.slot and named.vendor != product.vendor and any(
                    by_id[source].field.partition(":")[0] in {"title", "body_marker"} for source in rival.sources)):
                found |= {key, other}
    return found


def _is_inconsistent(evidence: Sequence[ServerEvidence], items: Sequence[Item],
                     verdicts: Mapping[tuple[str, str], Verdict], catalog: Catalog) -> bool:
    """Answers that no single stack gives: many products in one header, or unrelated servers in one slot."""
    named: dict[tuple[str, str], set[str]] = {}
    for entry in evidence:
        if entry.field.startswith("header:"):
            signature = _signature_of(entry, catalog)
            if signature is not None:
                named.setdefault((entry.field, entry.value), set()).update(
                    product for product, _, _ in signature.supports)
    if any(len(products) >= MAX_HEADER_PRODUCTS for products in named.values()):
        return True
    # Files that only one product has, all of them there at the same place.
    asked = [entry for entry in evidence if "probe_confirm" in entry.lanes and entry.field.startswith("asset_path")]
    if len({catalog.products[item.product_id].vendor for entry in asked for item in entry.supports}) > 1:
        return True
    section = {entry.id: urlsplit(entry.url).path.split("/")[1:2] for entry in evidence}
    slots: dict[tuple[str, str, str], set[str]] = {}
    for (layer, name), verdict in verdicts.items():
        product = catalog.products[name]
        if product.slot not in EXCLUSIVE_SLOTS or verdict.support < CLAIMED:
            continue
        for item in items:
            if item.product == name and item.kind != "declared":
                path = "/".join(section.get(item.source, []))
                slots.setdefault((layer, product.slot, path), set()).add(product.vendor or product.id)
    return any(len(vendors) >= MAX_UNRELATED_SERVERS for vendors in slots.values())


def _doubtful_layers(evidence: Sequence[ServerEvidence], verdicts: Mapping[tuple[str, str], Verdict],
                     catalog: Catalog) -> set[tuple[str, str]]:
    """Products whose place in the chain of servers the evidence leaves open."""
    by_id = {entry.id: entry for entry in evidence}
    answers: dict[str, set[str]] = {}
    for entry in evidence:
        if entry.field.partition(":")[0] in _ONE_ANSWER:
            answers.setdefault(entry.field, set()).add(entry.value)
    varying = {name for name, values in answers.items() if len(values) > 1}
    found = {key for key, verdict in verdicts.items() if any(by_id[source].field in varying for source in verdict.sources)}
    # What opens the connection and what reads the request can be two machines.
    ends = {
        key: {by_id[source].family for source in verdict.sources if by_id[source].source == "active"}
        for key, verdict in verdicts.items()
        if verdict.level is not None and catalog.products[key[1]].slot in _CONNECTION_SLOTS}
    greeters = {key for key, families in ends.items() if "h2_settings" in families}
    readers = {key for key, families in ends.items() if families & {"protocol", "parser_error_page"}}
    if greeters and readers and greeters.isdisjoint(readers):
        found |= greeters | readers
    products = {product for (_, product), verdict in verdicts.items() if verdict.level is not None}
    if {"aws-waf", "aws-alb"} <= products and "cloudfront" not in products:
        found |= {key for key in verdicts if key[1] == "aws-waf"}  # it can be part of either
    return found


def _with_implied(product: str, catalog: Catalog) -> set[str]:
    return {product}.union(*(_with_implied(name, catalog) for name in catalog.products[product].implies))


def _marks_of_others(evidence: Sequence[ServerEvidence], catalog: Catalog) -> set[tuple[str, str]]:
    """Signatures and products whose shared mark belongs to the other product of a pair."""
    found: set[tuple[str, str]] = set()
    for pair, marks in _SHARED_MARKS:
        if not any(entry.signature_id in marks for entry in evidence):
            continue
        known = pair.intersection(
            item.product_id for entry in evidence if entry.signature_id not in marks for item in entry.supports)
        if len(known) == 1:
            (owner,), (other,) = known, pair - known
            names = _with_implied(other, catalog) - _with_implied(owner, catalog)
            found |= {(mark, name) for mark in marks for name in names}
    return found


def _verdicts(
    evidence: Sequence[ServerEvidence], catalog: Catalog,
) -> tuple[list[Item], dict[tuple[str, str], Verdict]]:
    excluded = _marks_of_others(evidence, catalog)
    items = [
        Item(
            support.product_id, support.layer, catalog.products[support.product_id].slot, entry.family,
            support.weight, entry.kind, signature.verified, f"{entry.field}={entry.value}", entry.id)
        for entry in evidence if (signature := _signature_of(entry, catalog)) is not None
        for support in entry.supports
        if support.product_id in catalog.products and (signature.id, support.product_id) not in excluded
    ]
    if any(item.layer == "edge" and item.slot == "cdn" for item in items):
        ends = {entry.id for entry in evidence
                if entry.family in _CONNECTION_FAMILIES or _CONNECTION_LANES.issuperset(entry.lanes)}
        items = [item for item in items if item.source not in ends or item.layer in {"edge", "service"}]
    return items, fuse(items, catalog.family_of, _outermost_cdn(evidence, catalog))


def judge(
    evidence: Sequence[ServerEvidence], catalog: Catalog, *, min_level: str = "low", oversized: bool = False,
) -> tuple[list[ServerProduct], bool]:
    """Products of one host in report order, and whether its answers contradict each other."""
    by_id = {entry.id: entry for entry in evidence}
    items, verdicts = _verdicts(evidence, catalog)
    inconsistent = oversized or _is_inconsistent(evidence, items, verdicts, catalog)
    conflicting = _conflicting_icons(verdicts, by_id, catalog)
    doubtful = _doubtful_layers(evidence, verdicts, catalog)
    products = []
    for (layer, name), verdict in verdicts.items():
        level, score = verdict.level, verdict.score
        if inconsistent and level is not None:
            score, level = min(score, INCONSISTENT_SCORE), "low"
        if level is None or _LEVELS.index(level) < _LEVELS.index(min_level):
            continue
        product = catalog.products[name]
        own = [by_id[source] for source in verdict.sources]
        version = _version(own, name, catalog)
        notes = {*verdict.notes}
        notes |= {"version_contradicted"} if version is not None and version.contradicted else set()
        notes |= {"conflicting_evidence"} if (layer, name) in conflicting else set()
        notes |= {"layer_uncertain"} if (layer, name) in doubtful else set()
        notes |= {"family_only"} if _is_family_only(own, name, catalog) else set()
        notes |= {"content_only"} if _is_content_only(own, catalog) else set()
        products.append(ServerProduct.model_validate({
            "product_id": name, "name": product.name, "vendor": product.vendor,
            "categories": list(product.categories), "layer": layer, "level": level, "score_per_mille": score,
            "families": list(verdict.families), "evidence_ids": list(verdict.sources),
            "version": None if version is None else ServerVersion.model_validate({
                "text": version.text, "minimum": version.minimum,
                "maximum_exclusive": version.maximum_exclusive, "basis": version.basis}),
            "declared_only": all(entry.kind == "declared" for entry in own),
            "notes": [note for note in get_args(ServerNote) if note in notes],
        }))
    products.sort(key=lambda entry: (_LAYERS[entry.layer], -entry.score_per_mille, entry.product_id))
    return products, inconsistent


# --- hosts --------------------------------------------------------------------------------------


def _weight(evidence: ServerEvidence) -> int:
    return max((item.weight for item in evidence.supports), default=0)


def _join_evidence(found: dict[str, ServerEvidence], entry: ServerEvidence) -> None:
    """One entry per identifier: two facts, or two targets, can carry the same one."""
    known = found.get(entry.id)
    if known is None:
        found[entry.id] = entry.model_copy(deep=True)
        return
    known.count = min(known.count + entry.count, MAX_COUNT)
    known.lanes = sorted({*known.lanes, *entry.lanes})
    known.truncated = known.truncated or entry.truncated
    if entry.source == "passive":
        known.source, known.probe = "passive", None
    supports = {(item.product_id, item.layer): item for item in entry.supports}
    supports |= {(item.product_id, item.layer): item for item in known.supports}
    known.supports = [supports[key] for key in sorted(supports)]
    if (entry.url, entry.status or 0) < (known.url, known.status or 0):
        known.url, known.status = entry.url, entry.status


def _keep_evidence(host: ServerHost, limit: int) -> int:
    """Cut the evidence of a host after its products were judged on all of it."""
    dropped = len(host.evidence) - limit
    if dropped <= 0:
        return 0
    host.evidence = host.evidence[:limit]
    host.truncated = True
    kept = {entry.id for entry in host.evidence}
    for product in host.products:
        product.evidence_ids = [identifier for identifier in product.evidence_ids if identifier in kept]
    return dropped


def _finish_host(
    host: ServerHost, catalog: Catalog, min_level: str, notes: Collection[str], *, oversized: bool = False,
) -> int:
    """Judge a host and apply its limits; the number of evidence entries that were cut."""
    host.products, inconsistent = judge(host.evidence, catalog, min_level=min_level, oversized=oversized)
    found = {*notes, *(["inconsistent_responses"] if inconsistent else [])}
    if any("development_page" in signature.notes for entry in host.evidence
           if (signature := _signature_of(entry, catalog)) is not None):
        found.add("development_page")
    slots = {(product.layer, catalog.products[product.product_id].slot) for product in host.products}
    if ("edge", "cdn") in slots and all(layer != "origin" for layer, _ in slots):
        found.add("origin_hidden")
    if (any(entry.signature_id == WAF_SIGNATURE and entry.value.startswith(_FILTERING) for entry in host.evidence)
            and all(slot not in _FILTER_SLOTS for _, slot in slots)
            and all(entry.family != "block_page" for entry in host.evidence)):
        found.add("unknown_waf")
    host.notes = [note for note in get_args(ServerNote) if note in found]
    if len(host.products) > MAX_PRODUCTS_PER_HOST:
        best = sorted(host.products, key=lambda p: (-p.score_per_mille, _LAYERS[p.layer], p.product_id))
        kept = {(p.layer, p.product_id) for p in best[:MAX_PRODUCTS_PER_HOST]}
        host.products = [p for p in host.products if (p.layer, p.product_id) in kept]
        host.truncated = True
    if len(host.unknown_headers) > MAX_HEADER_NAMES_PER_HOST:
        host.unknown_headers = host.unknown_headers[:MAX_HEADER_NAMES_PER_HOST]
        host.truncated = True
    host.evidence.sort(key=lambda entry: (-_weight(entry), entry.id))
    return _keep_evidence(host, MAX_EVIDENCE_PER_HOST)


def _intercepted_issuers(hosts: Mapping[str, HostFacts]) -> set[str]:
    """Issuers of a device that opens TLS connections on the way: no public authority vouches for
    the certificates, and unrelated sites share the issuer. The issuer alone is not enough, because
    most sites use the same public authority.

    The browser does not say who vouches for a certificate. What it saw (without a fingerprint)
    therefore counts only when no other connection of the scan could be verified."""
    sites: dict[str, set[str]] = {}
    trusted = {host.tls["issuer"] for host in hosts.values() if host.tls is not None and host.tls["verified"]}
    for origin, host in hosts.items():
        tls = host.tls
        if tls is not None and not tls["verified"] and tls["issuer"] and (tls["fingerprint"] or not trusted):
            sites.setdefault(tls["issuer"], set()).add(site_of(urlsplit(origin).hostname or ""))
    return {issuer for issuer, found in sites.items() if len(found) > 1 and issuer not in trusted}


def _agreeing_orders(facts: Iterable[ServerFact]) -> set[str]:
    """Header orders that at least two different responses show; one can be a coincidence."""
    found: dict[str, list[ServerFact]] = {}
    for fact in facts:
        if fact.kind == "header_order":
            found.setdefault(fact.value, []).append(fact)
    return {
        value for value, members in found.items()
        if any(fact.several_urls for fact in members) or len({fact.sample_url for fact in members}) > 1
        or len({status for fact in members for status in fact.status_classes}) > 1
    }


def _filter_evidence(fact: ServerFact) -> ServerEvidence:
    """The result of the comparison that looks for a filter. It supports no product."""
    identity = "|".join((fact.origin, WAF_SIGNATURE, WAF_FIELD, fact.value))
    return ServerEvidence.model_validate({
        "id": "e-" + hashlib.sha256(identity.encode("utf-8")).hexdigest()[:12],
        "signature_id": WAF_SIGNATURE, "family": "waf_behaviour", "kind": "behaviour", "source": "active",
        "probe": WAF_FIELD, "lanes": sorted(fact.lanes), "field": WAF_FIELD, "value": fact.value,
        "url": fact.sample_url, "status": fact.sample_status, "count": fact.count,
    })


def _build_host(
    origin: str, host: HostFacts, facts: Sequence[ServerFact], catalog: Catalog, intercepted: Collection[str],
    rows: Mapping[str, Mapping[str, Any]],
) -> tuple[ServerHost, set[str], bool]:
    parts = urlsplit(origin)
    notes: set[str] = set()
    opened = host.tls is not None and host.tls["issuer"] in intercepted and not host.tls["verified"]
    if opened:
        notes.add("tls_interception_suspected")
    soft_404 = any(fact.kind == "body_template" and fact.several_urls for fact in facts)
    if soft_404:
        notes.add("soft_404")
    if opened:
        facts = [fact for fact in facts if not (fact.kind == "probe" and _TLS_LANES.issuperset(fact.lanes))]
    joint = joint_signatures(facts, catalog)
    orders = _agreeing_orders(facts)
    evidence: dict[str, ServerEvidence] = {}
    for fact in facts:
        if "<internal-ip>" in fact.value or (fact.kind == "cookie_shape" and fact.value in INTERNAL_ADDRESS_SHAPES):
            notes.add("internal_address_exposed")
        if (opened and fact.kind in _TLS_KINDS) or (fact.kind == "header_order" and fact.value not in orders):
            continue
        if soft_404 and fact.kind in BODY_KINDS and fact.sample_status == 404:
            continue
        for entry in evidence_of(fact, sorted({*fact.signatures, *joint.get((fact.field, fact.value), ())}), catalog):
            _join_evidence(evidence, entry)
        if fact.kind == "probe" and fact.field == WAF_FIELD:
            entry = _filter_evidence(fact)
            evidence[entry.id] = entry
    by_kind: dict[str, set[str]] = {}
    for fact in facts:
        by_kind.setdefault(fact.kind, set()).add(fact.field if fact.kind == "header_name" else fact.value)
    unknown = {fact.field for fact in facts if fact.kind == "header_name" and not fact.signatures and fact.field}
    # The model refuses a list over its limit, so the limits come first.
    found = ServerHost.model_construct(
        origin=origin, scheme=parts.scheme, host=parts.hostname or "", port=parts.port or 0,
        addresses=_addresses(facts, catalog), http_versions=sorted(by_kind.get("http_version", ())),
        tls=None if host.tls is None else ServerTls.model_validate({
            **{name: host.tls[name] for name in ("version", "cipher", "alpn", "issuer", "subject", "san_count")},
            "san_sample": host.tls["san_sample"][:MAX_SAN_SAMPLE],
            "default_certificate": _default_certificate(evidence.values(), catalog),
        }),
        responses=dict(sorted(host.responses.items())), evidence=list(evidence.values()),
        unknown_headers=sorted(unknown), probes=[
            ServerProbeRecord.model_validate({"group": group, **rows[group]}) for group in SERVER_PROBE_GROUPS if group in rows],
    )
    return found, notes, "header_size" in by_kind


def _addresses(facts: Iterable[ServerFact], catalog: Catalog) -> list[ServerAddress]:
    found = {}
    for fact in facts:
        if fact.kind == "peer_address":
            owners = [
                (-weight, product) for identifier in fact.signatures if identifier in catalog.signatures
                for product, _, weight in catalog.signatures[identifier].supports]
            found[fact.value] = min(owners)[1] if owners else None
    return [ServerAddress(ip=ip, product_id=found[ip]) for ip in sorted(found)[:MAX_ADDRESSES_PER_HOST]]


def _default_certificate(evidence: Iterable[ServerEvidence], catalog: Catalog) -> str | None:
    owners = [
        (-item.weight, item.product_id) for entry in evidence for item in entry.supports
        if (signature := _signature_of(entry, catalog)) is not None
        and signature.family == "certificate" and "issuer" not in signature.field
    ]
    return min(owners)[1] if owners else None


def judge_origin(
    state: ServerInfoState, origin: str, catalog: Catalog,
) -> tuple[dict[tuple[str, str], Verdict], dict[str, ServerEvidence]]:
    """What is known about one origin while its probes run: verdicts and their evidence by identifier."""
    host = state.facts.hosts.get(origin)
    if host is None:
        return {}, {}
    facts = sorted(host.facts.values(), key=ServerFact.key)
    found, _, _ = _build_host(origin, host, facts, catalog, _intercepted_issuers(state.facts.hosts), {})
    return _verdicts(found.evidence, catalog)[1], {entry.id: entry for entry in found.evidence}


# --- reports ------------------------------------------------------------------------------------


def _host_requests(report: ServerInfoReport) -> int:
    return sum(probe.requests for host in report.hosts for probe in host.probes)


def _finish(report: ServerInfoReport, shared_requests: int) -> ServerInfoReport:
    """Totals and the size limit: this section must never cost a report its findings.
    ``shared_requests`` belong to the scan and to no single host."""
    while len(report.model_dump_json()) > MAX_SERVER_INFO_BYTES:
        cut = sum(_keep_evidence(host, len(host.evidence) // 2) for host in report.hosts)
        report.dropped.evidence += cut
        if cut:
            continue
        largest = max(report.hosts, key=lambda host: (len(host.unknown_headers), len(host.products), host.origin))
        if largest.unknown_headers:
            largest.unknown_headers = []
        elif largest.products:
            keep = sorted(largest.products, key=lambda p: (-p.score_per_mille, p.product_id))[:len(largest.products) // 2]
            largest.products = [p for p in largest.products if p in keep]
        else:
            break
        largest.truncated = True
    dropped = report.dropped
    if report.state == "collected" and (
            dropped.hosts or dropped.facts or dropped.evidence or dropped.domains
            or any(host.truncated for host in report.hosts)):
        report.state, report.reason_code = "partial", "evidence_limit"
    report.counts = ServerInfoCounts(
        responses=sum(sum(host.responses.values()) for host in report.hosts),
        evidence=sum(len(host.evidence) for host in report.hosts),
        products=sum(len(host.products) for host in report.hosts),
        probe_requests=shared_requests + _host_requests(report),
    )
    return report


def build_server_info(state: ServerInfoState) -> ServerInfoReport | None:
    """Judge what one scan observed; ``None`` when the feature is off."""
    if not state.enabled:
        return None
    catalog = load_catalog()
    kept, lost = state.facts.kept()
    intercepted = _intercepted_issuers(state.facts.hosts)
    hosts, cut = [], 0
    for origin, facts in kept.items():
        host, notes, oversized = _build_host(
            origin, state.facts.hosts[origin], facts, catalog, intercepted, state.probed.get(origin, {}))
        notes |= state.probe_notes.get(origin, set())
        host.truncated = origin in lost
        cut += _finish_host(host, catalog, state.config.min_level, notes, oversized=oversized)
        hosts.append(ServerHost.model_validate(host.model_dump()))
    reason = state.reason()
    unfinished = any(row["outcome"] in {"stopped", "failed"} for rows in state.probed.values() for row in rows.values())
    return _finish(ServerInfoReport.model_validate({
        "state": "partial" if reason or unfinished else "collected", "reason_code": reason,
        "catalog_version": catalog.version, "catalog_digest": catalog.digest, "probes": state.probe_groups,
        "hosts": hosts, "domains": state.domains, "origin_candidates": state.origin_candidates,
        "dropped": ServerInfoDropped(
            hosts=len(state.facts.dropped_hosts), facts=sum(lost.values()), evidence=cut, domains=state.dropped_domains),
    }), sum(row["requests"] for row in state.probed.get(SCAN_ROW, {}).values()))


def _merge_domains(parts: Sequence[tuple[str, ServerInfoReport]]) -> list[ServerDomain]:
    """One entry per name. Two targets of one domain asked the same questions."""
    found: dict[str, ServerDomain] = {}
    for target, part in parts:
        for domain in part.domains:
            known = found.get(domain.domain)
            if known is None:
                found[domain.domain] = domain.model_copy(update={"target_ids": [target]}, deep=True)
                continue
            known.target_ids = sorted({*known.target_ids, target})
            known.cname_chains = _union(known.cname_chains, domain.cname_chains, lambda chain: (chain.name,))
            known.nameservers = _union(known.nameservers, domain.nameservers, lambda server: (server.name,))
            known.mail_exchangers += [
                server for server in domain.mail_exchangers
                if server.name not in {other.name for other in known.mail_exchangers}]
            known.spf, known.dmarc = known.spf or domain.spf, known.dmarc or domain.dmarc
            known.txt_services = sorted({*known.txt_services, *domain.txt_services})
            known.takeover_candidates = _union(
                known.takeover_candidates, domain.takeover_candidates, lambda item: (item.name, item.service))
    return [found[name] for name in sorted(found)]


_Row = TypeVar("_Row")


def _union(one: Iterable[_Row], other: Iterable[_Row], key: Callable[[_Row], tuple[str, ...]]) -> list[_Row]:
    """Rows of both lists by key; of two with the same key the first list's stays."""
    found = {key(row): row for row in other} | {key(row): row for row in one}
    return [found[name] for name in sorted(found)]


def _merge_candidates(parts: Sequence[tuple[str, ServerInfoReport]]) -> list[OriginCandidate]:
    found: dict[tuple[str, str], OriginCandidate] = {}
    for target, part in parts:
        for candidate in part.origin_candidates:
            key = (candidate.host, candidate.address)
            known = found.get(key)
            targets = sorted({target, *(known.target_ids if known is not None else ())})
            # An address one target may contact is one the others only list.
            best = candidate if known is None or (candidate.contacted and not known.contacted) else known
            found[key] = best.model_copy(update={"target_ids": targets})
    return [found[key] for key in sorted(found)]


def _merge_host(origin: str, members: Sequence[tuple[str, ServerHost]], catalog: Catalog,
                min_level: str) -> tuple[ServerHost, int]:
    first = members[0][1]
    evidence: dict[str, ServerEvidence] = {}
    responses: dict[str, int] = {}
    probes: dict[str, ServerProbeRecord] = {}
    for _, host in members:
        for name, count in host.responses.items():
            responses[name] = responses.get(name, 0) + count
        for entry in host.evidence:
            _join_evidence(evidence, entry)
        for record in host.probes:
            # Probed once and shared: the larger record is the one that was really sent.
            if record.group not in probes or record.requests > probes[record.group].requests:
                probes[record.group] = record
    addresses = sorted({(address.ip, address.product_id or "") for _, host in members for address in host.addresses})
    merged = ServerHost.model_construct(
        origin=origin, scheme=first.scheme, host=first.host, port=first.port,
        target_ids=sorted({target for target, _ in members}),
        addresses=[ServerAddress(ip=ip, product_id=owner or None) for ip, owner in addresses[:MAX_ADDRESSES_PER_HOST]],
        http_versions=sorted({version for _, host in members for version in host.http_versions}),
        tls=next((host.tls for _, host in members if host.tls is not None), None),
        responses=dict(sorted(responses.items())), evidence=list(evidence.values()),
        unknown_headers=sorted({name for _, host in members for name in host.unknown_headers}),
        probes=[probes[group] for group in SERVER_PROBE_GROUPS if group in probes],
        truncated=any(host.truncated for _, host in members),
    )
    notes = {note for _, host in members for note in host.notes}
    cut = _finish_host(merged, catalog, min_level, notes, oversized="inconsistent_responses" in notes)
    return ServerHost.model_validate(merged.model_dump()), cut


def merge_server_info(
    parts: Iterable[tuple[str, ServerInfoReport | None]], *, min_level: str = "low",
) -> ServerInfoReport | None:
    """One section for several targets; it does not depend on the order of ``parts``.

    Products are judged again on the joined evidence: scores of separate scans cannot be averaged.
    """
    present = sorted(((target, part) for target, part in parts if part is not None), key=lambda item: item[0])
    if not present:
        return None
    catalog = load_catalog()
    dropped = {
        name: sum(getattr(part.dropped, name) for _, part in present) for name in ServerInfoDropped.model_fields}
    grouped: dict[str, list[tuple[str, ServerHost]]] = {}
    for target, part in present:
        for host in part.hosts:
            grouped.setdefault(host.origin, []).append((target, host))
    hosts = []
    for origin in sorted(grouped)[:MAX_SERVER_HOSTS]:
        merged, cut = _merge_host(origin, grouped[origin], catalog, min_level)
        dropped["evidence"] += cut
        hosts.append(merged)
    dropped["hosts"] += len(grouped) - len(hosts)
    states = {part.state for _, part in present}
    reasons = {part.reason_code for _, part in present}
    groups = {group for _, part in present for group in part.probes}
    domains, candidates = _merge_domains(present), _merge_candidates(present)
    dropped["domains"] += max(len(domains) - MAX_DOMAINS, 0)
    return _finish(ServerInfoReport.model_validate({
        "state": "partial" if "partial" in states else "not_collected" if states == {"not_collected"} else "collected",
        "reason_code": next((reason for reason in REASONS if reason in reasons), None),
        "catalog_version": catalog.version, "catalog_digest": catalog.digest,
        "probes": [group for group in SERVER_PROBE_GROUPS if group in groups], "hosts": hosts,
        "domains": domains[:MAX_DOMAINS], "origin_candidates": candidates[:MAX_CANDIDATES], "dropped": dropped,
    }), sum(part.counts.probe_requests - _host_requests(part) for _, part in present))
