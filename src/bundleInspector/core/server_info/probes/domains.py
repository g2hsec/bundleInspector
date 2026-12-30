"""What DNS says about the names of the scan: who a host was handed to, and who serves the domain.

Only names the scan itself used are looked up, with the domain they belong to and the names their mail
records refer to. None is guessed, and no provider is asked whether a name could be taken.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import secrets
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx

from bundleInspector.core.server_info.catalog import load_catalog
from bundleInspector.core.server_info.facts import ServerFact, is_registry, site_of
from bundleInspector.core.server_info.matching import ResponseView, matching_signatures
from bundleInspector.core.server_info.probes.doh import (
    NOERROR,
    NXDOMAIN,
    DnsAnswer,
    Resolver,
    dns_name,
    is_under,
    parents,
)
from bundleInspector.core.server_info.probes.mail_policy import (
    MAX_SPF_LOOKUPS,
    SPF_HARD_CAP,
    SpfResult,
    read_dmarc,
    read_spf,
)
from bundleInspector.core.server_info.state import MAX_DOMAINS, Row
from bundleInspector.storage.models import (
    ServerCnameChain,
    ServerDmarc,
    ServerDnsName,
    ServerDomain,
    ServerSpf,
    ServerTakeoverCandidate,
)

if TYPE_CHECKING:
    from bundleInspector.core.server_info.probes.plan import ProbeRunner

LANE = "probe_dns"
MAX_HOPS = 16
MAX_APEX_QUESTIONS = 4
MAX_MAIL_HOSTS = 4
BATCH = 10
HOST_COST = 3 + MAX_APEX_QUESTIONS  # A, AAAA, a random neighbour and the domain
HOST_SHARE = 240  # of all lookups; the domains get the rest
DOMAIN_COST = 3 + 2 + MAX_MAIL_HOSTS + 8 + SPF_HARD_CAP
SETTLED_SECONDS = 300.0  # an answer that is the same after this time is no passing state
_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
# Names that mean something inside a network only. They are nobody else's business.
_PRIVATE = frozenset({
    "arpa", "corp", "example", "home", "internal", "intranet", "invalid", "lan", "local", "localdomain",
    "localhost", "onion", "private", "test",
})
_S3_HOPS = frozenset({"dns.cname.aws-s3-rest", "dns.cname.aws-s3-website"})
# A bucket of this form belongs to the namespace of one account: nobody else can create it.
_ACCOUNT_BUCKET = re.compile(r"-an\.s3[.-]")
# Without the region in its name, an environment has a random part that cannot be chosen.
_BEANSTALK = re.compile(r"[a-z0-9-]{1,63}\.[a-z]{2}(?:-[a-z]{2,12}){1,3}-\d\.elasticbeanstalk\.com")


def lookup_name(host: str) -> str | None:
    """A host as DNS writes it; ``None`` for what an outsider must not be asked about."""
    try:
        name = dns_name(httpx.URL(scheme="https", host=host).raw_host.decode("ascii"))
    except (httpx.InvalidURL, UnicodeError, ValueError):
        return None
    last = name.rpartition(".")[2]
    if "." not in name or last in _PRIVATE or last.isdecimal() or len(name) > 253:
        return None
    try:
        ipaddress.ip_address(name)
    except ValueError:
        return name
    return None


def cname_chain(name: str, hops: Iterable[tuple[str, str]]) -> list[str]:
    """Follows the names, whatever order the answer has them in, up to one that came before."""
    table = dict(hops)
    chain: list[str] = []
    seen = {name}
    while name in table and len(chain) < MAX_HOPS:
        name = table[name]
        if not name or name in seen:
            break
        seen.add(name)
        chain.append(name)
    return chain


def public_values(values: Iterable[str]) -> list[str]:
    """The addresses among the values of a record that are reachable on the internet."""
    found = set()
    for value in values:
        try:
            address = ipaddress.ip_address(value.strip())
        except ValueError:
            continue
        if address.is_global and not address.is_multicast:
            found.add(str(address))
    return sorted(found)


@dataclass
class _Host:
    name: str
    origins: list[str]
    chain: list[str] = field(default_factory=list)
    rcode: int = -1
    resolves: bool = False
    addresses: list[str] = field(default_factory=list)
    apex: str | None = None
    wildcard: bool = False
    asked: float = 0.0

    @property
    def shown(self) -> str:
        """One record for all names under a parent is reported once, for the parent."""
        return f"*.{self.name.partition('.')[2]}" if self.wildcard else self.name


class _Survey:
    def __init__(self, runner: ProbeRunner, resolver: Resolver) -> None:
        self.state, self.resolver, self.catalog = runner.state, resolver, load_catalog()
        self.for_origins = "origin" in self.state.probe_groups
        self.answered = False
        self.dropped = 0
        self._neighbours: dict[str, str] = {}

    async def _lookup(self, name: str, rtype: str) -> DnsAnswer:
        answer = await self.resolver.lookup(name, rtype)
        self.answered = self.answered or answer.ok
        return answer

    def _products(self, name: str, value: str) -> tuple[list[str], set[str]]:
        """Products a DNS name belongs to, the most certain first, and the signatures that say so."""
        found = set(matching_signatures(ResponseView(values={name: [value]}), name, value, self.catalog))
        supports = sorted({
            (-weight, product) for identifier in found
            for product, _, weight in self.catalog.signatures[identifier].supports})
        return [product for _, product in supports], found

    # --- hosts --------------------------------------------------------------------------------

    def _names(self) -> list[_Host]:
        """The names the scan used, those of the given addresses first, a parent before its children."""
        facts, found = self.state.facts, dict[str, list[str]]()
        for origin in sorted(facts.hosts):
            name = lookup_name(urlsplit(origin).hostname or "")
            if name is not None:
                found.setdefault(name, []).append(origin)
        for host in sorted(facts.attempted):
            name = lookup_name(host)
            if name is not None:
                found.setdefault(name, [])
        return sorted(
            (_Host(name, origins) for name, origins in found.items()),
            key=lambda host: (facts.seeds.isdisjoint(host.origins), host.name.count("."), host.name))

    async def _hosts(self) -> list[_Host]:
        """In rounds: how many are asked before the limit does not depend on which answer is first."""
        waiting, found = self._names(), list[_Host]()
        while waiting and not self.resolver.unavailable:
            room = min(BATCH, (HOST_SHARE - self.resolver.used) // HOST_COST)
            batch: list[_Host] = []
            for host in waiting[:max(room, 0)]:
                if any(is_under(host.name, other.name) for other in batch):
                    break  # the answer for the parent can settle this one
                batch.append(host)
            if not batch:
                break
            await asyncio.gather(*map(self._look_at, batch))
            found += batch
            waiting = waiting[len(batch):]
        self.dropped += len(waiting)
        return found

    async def _look_at(self, host: _Host) -> None:
        host.asked = asyncio.get_running_loop().time()
        answers = [answer for answer in await asyncio.gather(
            self._lookup(host.name, "A"), self._lookup(host.name, "AAAA")) if answer.ok]
        if not answers:
            return
        host.chain = cname_chain(host.name, (hop for answer in answers for hop in answer.hops))
        host.rcode = min((answer.rcode for answer in answers), key=lambda code: (code != NOERROR, code))
        host.resolves = any(answer.values for answer in answers)
        host.addresses = public_values(value for answer in answers for value in answer.values)
        host.apex = await self._apex(host, answers)
        parent = next(iter(parents(host.name)), None)
        if host.chain and host.apex and parent and is_under(parent, host.apex):
            neighbour = self._neighbours.setdefault(parent, f"{secrets.token_hex(8)}.{parent}")
            other = await self._lookup(neighbour, "A")
            host.wildcard = other.ok and cname_chain(neighbour, other.hops) == host.chain

    async def _apex(self, host: _Host, answers: Sequence[DnsAnswer]) -> str | None:
        """The domain a name belongs to: the owner of the SOA record above it. The record that comes
        with the answer for an alias belongs to its target, so the parents are asked for an alias."""
        def own(answer: DnsAnswer) -> str | None:
            zone = answer.zone or ""
            return zone if "." in zone and is_under(host.name, zone) and not is_registry(zone) else None

        if not host.chain:
            known = next(filter(None, map(own, answers)), None)
            if known is not None:
                return known
        asked = [*([] if host.chain else [host.name]), *parents(host.name)][:MAX_APEX_QUESTIONS]
        for name in asked:
            zone = own(await self._lookup(name, "SOA"))
            if zone is not None:
                return zone
        return None

    # --- facts for the hosts --------------------------------------------------------------------

    def _chain_facts(self, host: _Host) -> list[ServerFact]:
        """The first provider in a chain is the one the owner chose. What follows is how that provider
        works, unless the first one only spreads the load over others."""
        facts, chosen = [], set[str]()
        for hop in host.chain:
            products, signatures = self._products("dns:CNAME", hop)
            if not products or (chosen and chosen.isdisjoint(products)):
                continue
            if any(self.catalog.products[product].layer != "service" for product in products):
                chosen.update(products)
            facts += [ServerFact(
                origin=origin, kind="dns", field="CNAME", value=hop, lanes={LANE}, sample_url=f"{origin}/",
                signatures=tuple(sorted(signatures))) for origin in host.origins]
        return facts

    # --- takeover candidates ----------------------------------------------------------------------

    def _services(self, hop: str) -> list[Mapping[str, Any]]:
        """Services of the public list a name belongs to, by the longest suffix."""
        found = [
            (len(suffix), service) for service in self.catalog.takeover_services
            for suffix in service["suffixes"] if is_under(hop, suffix)]
        longest = max((length for length, _ in found), default=0)
        matched = [service for length, service in found if length == longest]
        if not matched and not _S3_HOPS.isdisjoint(self._products("dns:CNAME", hop)[1]):
            matched = [service for service in self.catalog.takeover_services if service["id"] == "dns.takeover.aws-s3"]
        return matched

    async def _candidate(self, host: _Host) -> ServerTakeoverCandidate | None:
        if not host.chain or host.apex is None:
            return None
        marks = {mark for origin in host.origins
                 if origin in self.state.leads for mark in self.state.leads[origin].services}
        known = False
        for hop in host.chain:
            for service in self._services(hop):
                known = True
                if service["state"] == "not_claimable":
                    continue
                if service["how"] == "body" and service["id"] in marks and not _ACCOUNT_BUCKET.search(hop):
                    return self._row(host, service["name"], service["state"],
                                     f"CNAME {hop}, page text: {service['markers'][0]}")
                if service["how"] == "nxdomain" and hop == host.chain[-1] and not host.resolves and (
                        "elasticbeanstalk" not in hop or _BEANSTALK.fullmatch(hop)):
                    return await self._gone(host, service)
        return None if known or host.rcode != NXDOMAIN else await self._unregistered(host)

    async def _gone(self, host: _Host, service: Mapping[str, Any]) -> ServerTakeoverCandidate:
        """Asked again when everything else is done: one answer can be a passing state."""
        name, state, target = service["name"], service["state"], host.chain[-1]
        if host.rcode != NXDOMAIN:
            return self._row(host, name, "inconclusive", f"CNAME {target}: {_rcode(host.rcode)} without an address")
        again = await self.resolver.lookup(host.name, "A", turn=1)
        if not again.missing:
            return self._row(host, name, "inconclusive", f"CNAME {target}: not NXDOMAIN when asked again")
        settled = asyncio.get_running_loop().time() - host.asked >= SETTLED_SECONDS
        if not settled and state == "listed_claimable":
            state = "needs_owner_check"
        return self._row(host, name, state, f"CNAME {target}: NXDOMAIN twice, " + (
            "at least 5 minutes apart" if settled else "less than 5 minutes apart"))

    async def _unregistered(self, host: _Host) -> ServerTakeoverCandidate | None:
        target = site_of(host.chain[-1])
        if is_under(host.apex or "", target) or not (await self._lookup(target, "SOA")).missing:
            return None
        return self._row(host, target, "needs_owner_check", f"CNAME {host.chain[-1]}: the domain {target} does not exist")

    @staticmethod
    def _row(host: _Host, service: str, state: str, evidence: str) -> ServerTakeoverCandidate:
        return ServerTakeoverCandidate.model_validate(
            {"name": host.shown, "service": service, "state": state, "evidence": evidence})

    # --- domains ------------------------------------------------------------------------------

    async def _domain(self, apex: str, hosts: Sequence[_Host]) -> ServerDomain:
        """The records of the organization. A domain of a provider says nothing about its customer."""
        domain = ServerDomain(domain=apex, cname_chains=[ServerCnameChain(
            name=host.name, hops=host.chain, rcode=_rcode(host.rcode), wildcard=host.wildcard,
            hop_products=[next(iter(self._products("dns:CNAME", hop)[0]), "") for hop in host.chain],
        ) for host in hosts if host.chain])
        if any(self._products("dns:CNAME", name)[1] for name in (apex, *(host.name for host in hosts))):
            return domain
        servers, mail, texts = await asyncio.gather(*(self._lookup(apex, rtype) for rtype in ("NS", "MX", "TXT")))
        domain.nameservers = [self._named("dns:NS", name) for name in sorted({dns_name(value) for value in servers.values})]
        exchangers = sorted({_exchanger(value) for value in mail.values})
        domain.mail_exchangers = [self._named("dns:MX", name) for _, name in exchangers]
        domain.txt_services = sorted({
            service["name"] for service in self.catalog.txt_services.values()
            if any(text.startswith(tuple(service["prefixes"])) for text in texts.values)})
        spf, dmarc = await asyncio.gather(read_spf(apex, self._lookup), read_dmarc(apex, self._lookup))
        if spf is not None:
            domain.spf = ServerSpf(
                policy=spf.policy, lookups=spf.lookups, void_lookups=spf.void_lookups,
                over_limit=spf.lookups > MAX_SPF_LOOKUPS, providers=self._mail_services(spf.includes))
        domain.dmarc = ServerDmarc.model_validate(dmarc) if dmarc is not None else None
        if self.for_origins:
            await self._note_addresses(apex, hosts, spf, [name for _, name in exchangers])
        return domain

    def _named(self, name: str, value: str) -> ServerDnsName:
        return ServerDnsName(name=value or ".", product_id=next(iter(self._products(name, value)[0]), None))

    def _mail_services(self, includes: Iterable[str]) -> list[str]:
        """Who may send mail for the domain; a name nobody knows stays as it is."""
        return sorted({next(iter(self._products("dns:SPF", name)[0]), name) for name in includes})

    async def _note_addresses(
        self, apex: str, hosts: Iterable[_Host], spf: SpfResult | None, exchangers: Iterable[str],
    ) -> None:
        """Addresses the domain itself names, for the comparison with the address behind a CDN."""
        own = [name for name in exchangers if name and is_under(name, apex)][:MAX_MAIL_HOSTS]
        answers = await asyncio.gather(
            self._lookup(apex, "A"), self._lookup(apex, "AAAA"), *(self._lookup(name, "A") for name in own))
        found = {("dns_record", address) for answer in answers[:2] for address in public_values(answer.values)}
        found |= {("mx", address) for answer in answers[2:] for address in public_values(answer.values)}
        found |= {("spf", address) for address in public_values(spf.addresses if spf is not None else ())}
        for host in hosts:
            for origin in host.origins:
                lead = self.state.lead(origin)
                if lead is not None:
                    lead.note_records(found)

    async def run(self) -> bool:
        """Whether there was a name to look up."""
        hosts = await self._hosts()
        if not hosts:
            return bool(self.dropped)
        by_apex: dict[str, list[_Host]] = {}
        for host in hosts:
            if host.apex is not None:
                by_apex.setdefault(host.apex, []).append(host)
        gone = 2 * sum(host.rcode == NXDOMAIN and bool(host.chain) for host in hosts)  # asked once more
        domains: dict[str, ServerDomain] = {}
        for apex in sorted(by_apex):
            if len(domains) >= MAX_DOMAINS or self.resolver.left < DOMAIN_COST + gone:
                break
            domains[apex] = await self._domain(apex, by_apex[apex])
        self.dropped += len(by_apex) - len(domains)
        for apex, domain in domains.items():
            found = {(row.name, row.service): row for host in by_apex[apex]
                     if (row := await self._candidate(host)) is not None}
            domain.takeover_candidates = [found[key] for key in sorted(found)]
        # Stored at once: a survey that did not come to its end is repeated as a whole.
        for host in hosts:
            for fact in self._chain_facts(host):
                self.state.facts.add(fact)
        self.state.domains = [
            domain.model_dump(mode="json") for domain in domains.values() if domain != ServerDomain(domain=domain.domain)]
        self.state.dropped_domains = self.dropped
        return True


def _rcode(code: int) -> str:
    return _RCODES.get(code, f"RCODE{code}" if code >= 0 else "")


def _exchanger(value: str) -> tuple[int, str]:
    """Preference and name of an MX record; an empty name says that the domain takes no mail."""
    preference, _, name = value.strip().partition(" ")
    return (int(preference) if preference.isdecimal() and len(preference) < 6 else 0), dns_name(name)


async def look_up_domains(runner: ProbeRunner, row: Row) -> None:
    def sent() -> None:
        row["requests"] += 1

    runner.progress("server information: DNS")
    async with Resolver(
        runner.config.doh_resolver, timeout=runner.config.probe_timeout_s, cache=runner.cache, sent=sent,
    ) as resolver:
        survey = _Survey(runner, resolver)
        any_name = await survey.run()
    if resolver.unavailable:
        row.update(outcome="stopped" if survey.answered else "failed", reason_code="resolver_unavailable")
    elif survey.dropped:
        row.update(outcome="stopped", reason_code="probe_budget")
    else:
        row.update(outcome="completed" if any_name else "skipped", reason_code=None)
