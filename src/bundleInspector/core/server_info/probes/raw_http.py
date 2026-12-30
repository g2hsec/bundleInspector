"""Requests no browser sends, and the shape of the answer: how a parser reacts to a wrong version, a
missing host, a long address or an unknown method survives a changed banner."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from bundleInspector.core.server_info.probes.plan import NotApplicable

if TYPE_CHECKING:
    from bundleInspector.core.server_info.probes.plan import OriginProbe, Seen
    from bundleInspector.core.server_info.probes.transport import Reply

LONG_PATH = 8500
# Every other status means that the request was handled like any other.
PARSER_STATUSES = frozenset({400, 414, 426, 431, 501, 505})
NO_ANSWER = frozenset({"connect", "refused", "timeout"})
_NGINX_TAIL = re.compile(rb"<hr><center>([A-Za-z]{1,20})(?:/[\d.]{1,20})?</center>")
_PAGES = (
    ("tengine", re.compile(rb"<hr/>Powered by Tengine")),
    ("httpsys", re.compile(rb'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4\.01//EN""http://www\.w3\.org/')),
    ("litespeed", re.compile(rb"<title> \d{3} [^\r\n<]{1,60}\r\n</title>")),
    ("lighttpd", re.compile(rb'<!DOCTYPE html>\n<html lang="en">\n <head>\n  <meta charset="UTF-8" />\n  <title>\d{3} ')),
    ("haproxy", re.compile(rb"<h1>400 Bad request</h1>\nYour browser sent an invalid request\.")),
    ("apache", re.compile(rb"Your browser sent a request that this server could not understand\.<br />")),
    ("tomcat", re.compile(rb"(?i)<title>HTTP Status \d{3} ")),
    ("jetty", re.compile(rb"<h2>HTTP ERROR \d{3}")),
    ("gunicorn", re.compile(rb"<h1><p>[^<\r\n]{1,80}</p></h1>")),
)


def reply_shape(reply: Reply) -> str:
    """A name for how an answer looks. It names no product: the catalogue does that."""
    code, body, phrase = reply.status, reply.body, reply.phrase or ""
    if code is None:
        return "no-status-line" if reply.raw else f"no-reply:{reply.end}"
    tail = _NGINX_TAIL.search(body)
    if tail is not None:  # nginx, openresty, angie, cloudflare ...
        return f"{code}-center:{tail[1].decode('ascii').lower()}"
    if phrase.endswith(": unsupported protocol version") or ": missing required Host header" in phrase:
        return f"{code}-go-text"
    page = next((name for name, rule in _PAGES if rule.search(body)), None)
    if page is not None:
        return f"{code}-{page}-page" + ("-no-phrase" if reply.phrase == "" else "")
    if body:
        return f"{code}-other"
    names = sorted({name.lower() for name, _ in reply.headers})[:8]
    return f"{code}-empty:{','.join(names)}" if names else f"{code}-bare"


def allow_form(value: str | None) -> str:
    """How a server writes the list of methods it knows."""
    if value is None:
        return "absent"
    return "comma-space" if re.search(r",\s", value) else "no-space"


class _Candidates:
    """Which products the answers so far leave; a fork counts as its base."""

    def __init__(self, probe: OriginProbe) -> None:
        self.catalog = probe.catalog
        self.bases = {fork: base for base, forks in probe.catalog.family_of.items() for fork in forks}
        self.left: set[str] = set()

    def note(self, seen: Seen) -> None:
        named = {
            self.bases.get(product, product) for identifier in seen.signatures
            if (signature := self.catalog.signatures[identifier]).family in {"protocol", "parser_error_page"}
            for product, _, _ in signature.supports}
        self.left = (self.left & named or self.left | named) if named else self.left

    @property
    def settled(self) -> bool:
        return len(self.left) == 1


def _record(probe: OriginProbe, name: str, seen: Seen, value: str) -> None:
    """One answer counts once: as the page of a server, or else as its shape."""
    if not probe.has_family(seen, "parser_error_page") and not value.startswith("no-reply"):
        probe.add(seen, name, value)


async def versions(probe: OriginProbe) -> bool:
    """A version nobody speaks, a version that is only odd, no host, and a long address."""
    if probe.knows_front(("front", "edge")):
        raise NotApplicable
    asked = (
        ("http99", {"version": "HTTP/9.9"}), ("http12", {"version": "HTTP/1.2"}), ("no-host", {"host": False}),
        ("long-url", {"pad_to": LONG_PATH}),
    )
    answered, candidates = False, _Candidates(probe)
    for name, line in asked:
        if candidates.settled:
            break  # the rest would only repeat it
        seen = await probe.ask(probe.random_path(), **line)
        reply = seen.reply
        answered = answered or reply.end not in NO_ANSWER
        shape = reply_shape(reply)
        if reply.status is not None and reply.status not in PARSER_STATUSES:
            shape = "processed"
        _record(probe, f"protocol:{name}", seen, shape)
        if seen.refused:
            break  # what answered is the filter in front of the server
        candidates.note(seen)
    return answered


async def methods(probe: OriginProbe) -> bool:
    """A method every server knows, and one that does not exist."""
    if probe.knows_front(("front",), behaviour=False):
        raise NotApplicable
    answered, candidates = False, _Candidates(probe)
    for name in ("OPTIONS", "FOO"):
        if candidates.settled or (name == "FOO" and probe.has_filter()):
            break
        seen = await probe.ask(probe.random_path(), also=("header:allow",), method=name)
        answered = answered or seen.reply.end not in NO_ANSWER
        if seen.reply.status is not None:
            _record(probe, f"method:{name}", seen,
                    f"{reply_shape(seen.reply)};allow={allow_form(seen.reply.header('allow'))}")
        if seen.refused:
            break
        candidates.note(seen)
    return answered
