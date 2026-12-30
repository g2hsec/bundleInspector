"""Addresses that may be the server behind a CDN, taken from what the scan already knows.

They are listed. One is contacted only if the address itself is written in the scope: that a host is in
scope says nothing about the machine somebody else may run at an address.
"""

from __future__ import annotations

import asyncio
import ipaddress
from collections.abc import Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from bundleInspector.core.server_info.catalog import Catalog, load_catalog
from bundleInspector.core.server_info.certificates import read_certificate
from bundleInspector.core.server_info.facts import site_of
from bundleInspector.core.server_info.leads import Leads, hashed_names
from bundleInspector.core.server_info.matching import ResponseView, matching_signatures
from bundleInspector.core.server_info.page_facts import read_document
from bundleInspector.core.server_info.probes import transport
from bundleInspector.core.server_info.probes.plan import INTEGRITY_ERRORS, logger, peer_addresses
from bundleInspector.core.server_info.probes.transport import Reply
from bundleInspector.core.server_info.response_facts import read_validator
from bundleInspector.core.server_info.state import MAX_CANDIDATES, probe_row
from bundleInspector.storage.models import OriginCandidate

if TYPE_CHECKING:
    from bundleInspector.core.server_info.probes.plan import ProbeRunner
    from bundleInspector.core.server_info.state import ServerInfoState

GROUP = "origin"
MAX_CONTACTS = 3  # per origin
MIN_SIGNS = 2
_PROXIES = frozenset({"cdn", "waf", "bot_protection"})
# Address ranges of services many customers share: an address there is not one customer's server.
_SHARED = _PROXIES | {"paas", "object_storage", "load_balancer", "api_gateway"}
_CLOUDFLARE_ORIGIN = "tls.cert.cloudflare-origin"


def _is_shared(address: str, catalog: Catalog) -> bool:
    view = ResponseView(values={"address": [address]})
    return any(
        catalog.products[product].slot in _SHARED or product == "google-services"
        for identifier in matching_signatures(view, "address", address, catalog)
        for product, _, _ in catalog.signatures[identifier].supports)


def _is_proxied(state: ServerInfoState, origin: str, catalog: Catalog) -> bool:
    from bundleInspector.core.server_info.report import judge_origin

    return any(
        layer == "edge" and verdict.level is not None and catalog.products[product].slot in _PROXIES
        for (layer, product), verdict in judge_origin(state, origin, catalog)[0].items())


def find_candidates(state: ServerInfoState, origins: Iterable[str], catalog: Catalog) -> dict[str, dict[str, str]]:
    """For every origin behind a CDN the addresses that could be its own, and where each was found."""
    everyone = {origin: urlsplit(origin).hostname or "" for origin in state.facts.hosts}
    proxied = {origin for origin in everyone if _is_proxied(state, origin, catalog)}
    direct = [(site_of(host), peer_addresses(state, origin)) for origin, host in everyone.items() if origin not in proxied]
    found: dict[str, dict[str, str]] = {}
    for origin in sorted(proxied.intersection(origins)):
        host, lead = everyone[origin], state.leads.get(origin, Leads())
        known = set().union(*(peer_addresses(state, other) for other, name in everyone.items() if name == host))
        # The order is the one in which such places led to an origin in practice.
        places = [("unproxied_host", address) for site, own in direct if site == site_of(host) for address in own]
        places += [(source, address) for name in ("spf", "mx", "dns_record")
                   for source, address in lead.records if source == name]
        places += [("page_content", address) for address in lead.addresses]
        chosen: dict[str, str] = {}
        for source, address in places:
            if address not in known and ipaddress.ip_address(address).is_global and not _is_shared(address, catalog):
                chosen.setdefault(address, source)
        found[origin] = chosen
    return found


def _written_in(address: str, patterns: Iterable[str]) -> bool:
    """Whether an address stands in a list as itself; a pattern that covers it is not enough."""
    for pattern in patterns:
        try:
            if ipaddress.ip_address(pattern.strip().strip("[]")) == ipaddress.ip_address(address):
                return True
        except ValueError:
            continue
    return False


def signs(origin_host: str, lead: Leads, tls: Mapping[str, Any] | None, reply: Reply, certificate: bytes | None,
          url: str, catalog: Catalog) -> set[str]:
    """What the answer of an address has in common with the page the CDN gave."""
    found = set()
    page = read_document(reply.body, reply.header("content-type") or "", url, catalog.html_names)
    title = page.title[0].strip() if page.title else ""
    if title and title == lead.title and not matching_signatures(
            ResponseView(status=reply.status, values={"title": [title]}), "title", title, catalog, body=True):
        found.add("title")
    if len(hashed_names(page.tags.get("asset_path", ())) & set(lead.assets)) >= 2:
        found.add("assets")
    headers = {name.lower(): value for name, value in reversed(reply.headers)}
    if lead.etag and headers.get("etag") == lead.etag and read_validator(reply.status or 0, headers, len(reply.body)):
        found.add("etag")
    if certificate:
        try:
            items, summary = read_certificate(certificate)
        except ValueError:
            return found
        issuer = {f"certificate:{name}": values for name, values in items.items()}
        behind_cloudflare = any(
            _CLOUDFLARE_ORIGIN in matching_signatures(ResponseView(values=issuer), "certificate:issuer.OU", unit, catalog)
            for unit in items.get("issuer.OU", ()))
        if (tls is not None and tls["fingerprint"] == summary["fingerprint"]) or (
                behind_cloudflare and any(_covers(name, origin_host) for name in items["san"])):
            found.add("certificate")
    return found


def _covers(pattern: str, host: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    return pattern == host or (pattern.startswith("*.") and host.partition(".")[2] == pattern[2:])


async def _ask(runner: ProbeRunner, origin: str, address: str, catalog: Catalog) -> str:
    """One ordinary request for the first page, to the address and in the name of the host."""
    parts, lead = urlsplit(origin), runner.state.leads[origin]
    host = parts.hostname or ""
    timeout = runner.config.probe_timeout_s
    try:
        stream = await transport.connect(
            address, 443, context=transport.unverified_context("http/1.1"), server_name=host, timeout=timeout)
    except transport.NETWORK_ERRORS:
        return "not_reachable"
    connection = stream.get_extra_info("ssl_object")
    certificate = connection.getpeercert(binary_form=True) if connection is not None else None
    payload = transport.raw_request(host, urlsplit(lead.first_page).path or "/", user_agent=runner.user_agent)
    raw, end = await transport.exchange(stream, payload, transport.reply_wait, timeout=timeout)
    reply = transport.parse_raw_reply(raw, end)
    if reply.status in (None, 403):
        return "not_reachable"
    tls = runner.state.facts.hosts[origin].tls
    return "matches" if len(signs(host, lead, tls, reply, certificate, lead.first_page, catalog)) >= MIN_SIGNS else "differs"


async def compare_origins(runner: ProbeRunner, targets: Sequence[str]) -> None:
    state, catalog = runner.state, load_catalog()
    kept = {(item["host"], item["address"]): item for item in state.origin_candidates}
    waiting = [origin for origin in targets if runner.pending(origin, [GROUP])]
    candidates = find_candidates(state, waiting, catalog)
    for origin in waiting:
        host = urlsplit(origin).hostname or ""
        for address, source in candidates.get(origin, {}).items():
            kept.setdefault((host, address), {
                "host": host, "address": address, "source": source, "contacted": False, "outcome": "not_contacted"})
    chosen = {key: kept[key] for key in sorted(kept)[:MAX_CANDIDATES]}
    scope = runner.scope()
    for origin in waiting:
        rows = state.probed.setdefault(origin, {})
        host, lead = urlsplit(origin).hostname or "", state.leads.get(origin)
        allowed = [
            key for key in chosen if key[0] == host and not chosen[key]["contacted"]
            and _written_in(key[1], scope.config.allowed_domains) and scope.is_host_allowed(key[1])]
        if not allowed or lead is None or not lead.first_page or runner.refuse(lead.first_page) is not None:
            rows[GROUP] = probe_row(0, "skipped")
            continue
        room = runner.config.max_requests_per_origin - sum(row["requests"] for row in rows.values())
        if any(row["reason_code"] == "blocked_by_edge" for row in rows.values()):
            rows[GROUP] = probe_row(0, "stopped", "blocked_by_edge")
            continue
        if room <= 0:
            rows[GROUP] = probe_row(0, "skipped", "probe_budget")
            continue
        rows[GROUP] = probe_row(rows.get(GROUP, {}).get("requests", 0), "stopped", "probe_deadline")
        try:
            for key in allowed[:min(room, MAX_CONTACTS)]:
                await runner.limiter().acquire(origin)
                rows[GROUP]["requests"] += 1
                chosen[key].update(contacted=True, outcome=await _ask(runner, origin, key[1], catalog))
                await asyncio.sleep(runner.config.probe_interval_s)
        except INTEGRITY_ERRORS:
            raise
        except Exception as error:
            logger.warning("server probe origin failed: %s", type(error).__name__)
            rows[GROUP].update(outcome="failed", reason_code="internal_error")
        else:
            short = len(allowed) > min(room, MAX_CONTACTS)
            rows[GROUP].update(
                outcome="stopped" if short else "completed", reason_code="probe_budget" if short else None)
        state.origin_candidates = _stored(chosen)
    state.origin_candidates = _stored(chosen)


def _stored(chosen: Mapping[tuple[str, str], Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [OriginCandidate.model_validate(item).model_dump(mode="json") for item in chosen.values()]
