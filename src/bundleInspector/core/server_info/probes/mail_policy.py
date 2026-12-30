"""What a domain says about its mail: SPF (RFC 7208) and DMARC (RFC 9989).

Both are read as facts about the organization. Neither is judged, and nothing is expanded that needs
a sender.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from bundleInspector.core.server_info.probes.doh import (
    NOERROR,
    NXDOMAIN,
    DnsAnswer,
    dns_name,
    is_under,
)

SPF_HARD_CAP = 30  # records read for one domain
MAX_SPF_LOOKUPS, MAX_SPF_VOID = 10, 2  # what the standard allows a receiver
MAX_DEPTH = 10
_SPF_TERM = re.compile(r"([+?~-]?)([A-Za-z][A-Za-z0-9._-]{0,63})(?:([:=/])(.{0,253}))?")
_SPF_RECORD = re.compile(r"(?i)v=spf1(?: |$)")
_SPF_QUERY = ("include", "a", "mx", "ptr", "exists")
_DMARC = re.compile(r"v[ \t]{0,8}=[ \t]{0,8}DMARC1[ \t]{0,8}(?:;|$)")

Lookup = Callable[[str, str], Awaitable[DnsAnswer]]


@dataclass
class SpfResult:
    policy: str | None = None  # "-all", "~all", "?all", "+all"
    lookups: int = 0  # an upper limit: a receiver stops at the first term that agrees
    void_lookups: int = 0
    # What the domain's own records name, and not the records of the services they include.
    includes: list[str] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)  # single ones only
    issues: list[str] = field(default_factory=list)


async def read_spf(domain: str, lookup: Lookup) -> SpfResult | None:
    result, queries, start = SpfResult(), 0, dns_name(domain)

    async def walk(name: str, depth: int, path: tuple[str, ...], final: bool) -> None:
        nonlocal queries
        if name in path or depth > MAX_DEPTH:
            result.issues.append("loop")
            return
        if queries >= SPF_HARD_CAP:
            result.issues.append("query_cap")
            return
        queries += 1
        answer = await lookup(name, "TXT")
        if not answer.ok or answer.rcode not in (NOERROR, NXDOMAIN):
            result.issues.append("inconclusive")
            return
        if depth and not answer.values:
            result.void_lookups += 1
        records = [text for text in answer.values if _SPF_RECORD.match(text)]
        if len(records) != 1:
            result.issues.append("multiple_records" if records else "no_record")
            return
        terms = [term for term in map(_SPF_TERM.fullmatch, records[0].split()[1:65]) if term]
        end = next((index for index, term in enumerate(terms) if term[2].lower() == "all"), None)
        if final:  # a redirect hands over the policy, too
            result.policy = f"{terms[end][1] or '+'}all" if end is not None else None
        own = is_under(name, start)
        for term in terms[:end]:  # what stands behind "all" is ignored
            kind, target = term[2].lower(), dns_name(term[4] or "")
            if own and kind in {"ip4", "ip6"}:
                result.addresses += _single_address(term[4] or "")
            follow = kind == "include" or (kind == "redirect" and term[3] == "=" and end is None)
            if kind not in _SPF_QUERY and not follow:
                continue
            result.lookups += 1
            if follow and "%" in target:
                result.issues.append("macro")
            elif follow and target:
                if own and not is_under(target, start):
                    result.includes.append(target)
                await walk(target, depth + 1, (*path, name), final and kind == "redirect")

    await walk(start, 0, (), True)
    if result.issues == ["no_record"] and not result.lookups:
        return None
    return result


def _single_address(text: str) -> list[str]:
    """One address, not a range: nobody is asked which of its addresses is meant."""
    try:
        network = ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        return []
    return [str(network.network_address)] if network.num_addresses == 1 else []


def dmarc_names(domain: str) -> list[str]:
    """The names a receiver asks, in the order of RFC 9989; eight at most."""
    labels = dns_name(domain).split(".")
    names = [".".join(labels)]
    labels = labels[-7:] if len(labels) >= 8 else labels[1:]
    while labels:
        names.append(".".join(labels))
        labels = labels[1:]
    return names


def dmarc_record(values: Iterable[str]) -> dict[str, str] | None:
    """The tags of the one record that starts with its version; two such records count as none."""
    usable = [text for text in values if _DMARC.match(text)]
    if len(usable) != 1:
        return None
    tags: dict[str, str] = {}
    for part in usable[0].split(";")[:64]:
        name, equals, value = part.partition("=")
        if equals:
            tags.setdefault(name.strip().lower(), value.strip())
    return tags


async def read_dmarc(domain: str, lookup: Lookup) -> dict[str, Any] | None:
    found: dict[str, dict[str, str]] = {}
    start, last, organization = dns_name(domain), "", None
    for index, name in enumerate(dmarc_names(domain)):
        answer = await lookup(f"_dmarc.{name}", "TXT")
        if not answer.ok or answer.rcode not in (NOERROR, NXDOMAIN):
            return {"policy": None, "subdomain_policy": None, "source_domain": None, "issues": ["inconclusive"]}
        tags = dmarc_record(answer.values)
        if tags is None:
            continue
        found[name], last = tags, name
        public = tags.get("psd", "u").lower()
        if public == "n":
            organization = name
            break
        if public == "y" and index:  # a public suffix: the organization is one label below
            organization = ".".join(start.split(".")[-(name.count(".") + 2):])
            break
    if not found:
        return None
    if organization is None:
        organization = min(found, key=lambda name: name.count("."))
    source = next(name for name in (start, organization, last) if name in found)
    tags, issues = found[source], []
    policy = tags.get("p", "").lower()
    if policy not in {"none", "quarantine", "reject"}:
        issues.append("policy_missing_or_invalid")
        policy = "none"
    if tags.get("t", "").lower() == "y":
        issues.append("testing")
    issues += [f"legacy_tag:{name}" for name in ("pct", "rf", "ri") if name in tags]
    inherited = tags.get("sp", policy).lower()
    if inherited not in {"none", "quarantine", "reject"}:
        inherited = policy
    return {"policy": policy if source == start else inherited, "subdomain_policy": inherited,
            "source_domain": source, "issues": issues}
