"""Ordinary requests: declared icons, a path that does not exist, two ranges of a file, and the
documented request that confirms a candidate."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING
from urllib.parse import urljoin, urlsplit

from bundleInspector.core.server_info.catalog import CONFIRMATIONS, Confirmation
from bundleInspector.core.server_info.icons import icon_value
from bundleInspector.core.server_info.leads import MANIFEST_RANK, MIN_FILE_BYTES, cache_hit
from bundleInspector.core.server_info.probes.plan import BudgetSpent, NotApplicable

if TYPE_CHECKING:
    from bundleInspector.core.server_info.fusion import Verdict
    from bundleInspector.core.server_info.probes.plan import OriginProbe, Seen
    from bundleInspector.core.server_info.probes.transport import Reply

ICON_CAP = 512 * 1024
REDIRECTS = frozenset({301, 302, 303, 307, 308})
REFUSALS = frozenset({403, 406})
MAX_REDIRECTS = 2
MIN_CANDIDATE = 200
_HTML = (("Accept", "text/html"),)
_JSON = (("Accept", "application/json"),)
_BOUNDARY = re.compile(r"""^multipart/byteranges;.{0,64}?\bboundary="?([^";,\s]{1,128})""", re.IGNORECASE)
_LEVELS = (None, "low", "medium", "high", "confirmed")


# --- icon ---------------------------------------------------------------------------------------


async def icon(probe: OriginProbe) -> bool:
    lead = probe.lead
    links = lead.icons if lead is not None else []
    usable = [(rank, url) for rank, url in links if probe.runner.refuse(url) is None]
    declared = [url for rank, url in usable if rank < MANIFEST_RANK]
    if not declared and not (lead is not None and lead.data_icon):
        declared = [probe.url("/favicon.ico")]
    urls = list(dict.fromkeys([*declared, *(url for rank, url in usable if rank == MANIFEST_RANK)]))
    if not urls or all(probe.runner.refuse(url) is not None for url in urls):
        raise NotApplicable
    answered = False
    for url in urls:
        try:
            seen = await _icon(probe, url)
        except BudgetSpent:
            if answered:
                break  # further icons are a bonus, not a part that is missing
            raise
        answered = answered or seen
    return answered


async def _icon(probe: OriginProbe, url: str) -> bool:
    for _ in range(MAX_REDIRECTS + 1):
        if probe.runner.refuse(url) is not None:
            return True
        seen = await probe.fetch(url, (("Accept", "image/*,*/*;q=0.8"),), limit=ICON_CAP)
        reply = seen.reply
        location = reply.header("location")
        if reply.status in REDIRECTS and location:
            try:
                url = urljoin(url, location).partition("#")[0]
            except ValueError:
                return True
            continue
        if reply.status is not None and reply.status // 100 == 2 and reply.end == "complete":
            value = icon_value(reply.body)
            if value is not None:
                probe.add(seen, "icon_hash", value)
        return reply.status is not None
    return True


# --- a path that does not exist -----------------------------------------------------------------


async def notfound(probe: OriginProbe) -> bool:
    known = probe.missing_is_404
    path, server_page = probe.random_path(), _server_made_404(probe)
    if not known:
        seen = await probe.fetch(probe.url(path), _HTML)
        if seen.reply.status == 200:
            return await _same_page_for_all(probe, seen)
        if seen.reply.status != 404:
            return seen.reply.status is not None
        probe.missing_is_404 = True
        server_page = not seen.reply.body or probe.has_family(seen, "parser_error_page")
    if server_page:
        # The web server made the page itself, so the application was not asked.
        if known:
            raise NotApplicable
        return True
    # An error handler that knows JSON answers in the format of its framework. It may also refuse the
    # format (406), so only a 403 is a sudden refusal here.
    reply = await probe.fetch(probe.url(path), _JSON, sudden={403})
    return reply.reply.status is not None


def _server_made_404(probe: OriginProbe) -> bool:
    """Whether the 404 page the scan already received was made by the web server or the edge."""
    host = probe.runner.state.facts.hosts.get(probe.origin)
    signatures = probe.catalog.signatures
    return host is not None and any(
        signatures[identifier].family in {"parser_error_page", "block_page"}
        for fact in host.facts.values() if fact.sample_status == 404
        for identifier in fact.signatures if identifier in signatures)


async def _same_page_for_all(probe: OriginProbe, first: Seen) -> bool:
    """A site that answers unknown paths with 200: its "not found" page proves nothing."""
    second = await probe.fetch(probe.url(probe.random_path()), _HTML)
    if (second.reply.status == 200 and first.page is not None and second.page is not None
            and first.response is not None and first.page.template == second.page.template):
        probe.observer.add_same_page(first.response, first.page)
    return True


# --- two ranges of a file -----------------------------------------------------------------------


async def ranges(probe: OriginProbe) -> bool:
    found = probe.lead.ranged_file() if probe.lead is not None else None
    if found is None:
        raise NotApplicable
    url, public = found
    seen = await probe.fetch(
        url, (("Range", f"bytes=0-0,{MIN_FILE_BYTES - 1}-{MIN_FILE_BYTES - 1}"),), sudden=REFUSALS if public else ())
    reply = seen.reply
    boundary = _BOUNDARY.match(reply.header("content-type") or "")
    if reply.status == 206 and boundary is not None:
        probe.add(seen, "byterange", boundary[1], from_edge=from_cache(reply))
    return reply.status is not None


def from_cache(reply: Reply) -> bool:
    return cache_hit({name.lower(): value for name, value in reversed(reply.headers)})


# --- confirming a candidate ---------------------------------------------------------------------


def _wanted(probe: OriginProbe) -> list[Confirmation]:
    """Confirmations of the products that are likely but not certain, the likeliest first."""
    verdicts, evidence = probe.verdicts()
    best: dict[str, Verdict] = {}
    for (_, product), verdict in verdicts.items():
        if product not in best or verdict.score > best[product].score:
            best[product] = verdict
    wanted = []
    for item in CONFIRMATIONS:
        known = best.get(item.product)
        if known is None or known.score < MIN_CANDIDATE or known.level == "confirmed":
            continue
        if _LEVELS.index(known.level) < _LEVELS.index(item.min_level) or (item.families and not any(
                evidence[source].family in item.families for source in known.sources)):
            continue
        wanted.append((-known.score, item.id, item))
    return [item for _, _, item in sorted(wanted, key=lambda entry: entry[:2])]


async def confirm(probe: OriginProbe) -> bool:
    asked: set[tuple[str, tuple[tuple[str, str], ...]]] = set()
    answered = False
    sudden: frozenset[int]
    for item in _wanted(probe):
        if (item.path, item.headers) in asked:
            continue  # one path two frameworks share: its answer was compared with both
        asked.add((item.path, item.headers))
        if item.path == "<random>":
            path, sudden = probe.random_path(), REFUSALS if probe.missing_is_404 else frozenset()
        else:
            # A path of the product: a 403 is an ordinary answer to a request for it.
            path, sudden = item.path, frozenset()
            if probe.runner.refuse(probe.url(path)) is not None:
                continue
        seen = await probe.fetch(probe.url(path), item.headers, sudden=sudden)
        reply = seen.reply
        answered = answered or reply.status is not None
        kind = (reply.header("content-type") or "").lower()
        if item.content_type and reply.status == 200 and item.content_type in kind and seen.response is not None:
            probe.observer.add_path(seen.response, urlsplit(probe.url(path)).path)
    if not asked:
        raise NotApplicable
    return answered
