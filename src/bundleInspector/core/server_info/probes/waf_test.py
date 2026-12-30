"""Whether something in front of a site treats a suspicious text differently from a plain one.

Two requests of the same form that differ in nothing but the meaning of a value are compared, again and
again until the result is no coincidence. The texts do nothing wherever they arrive. The result can be
"a filter reacted" or "no reaction was seen", and never that there is no filter.
"""

from __future__ import annotations

import html
import random
import re
import secrets
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from statistics import median
from typing import TYPE_CHECKING
from urllib.parse import quote, unquote

from bundleInspector.core.server_info.probes.http_basic import from_cache
from bundleInspector.core.server_info.probes.plan import (
    BudgetSpent,
    HostStopped,
    NotApplicable,
    is_limited,
    peer_addresses,
)

if TYPE_CHECKING:
    from bundleInspector.core.server_info.probes.plan import OriginProbe, Seen
    from bundleInspector.core.server_info.state import ServerInfoState

FIELD = "waf"
BASELINES = 3
_NONCE = "abcdefghijklmnopqrstuvwxyz0123456789"
_WORDS = re.compile(r"\w{1,64}")
_IDENTIFIER = re.compile(r"[0-9a-fA-F]{8,}|\d{6,}|[A-Za-z0-9_-]{24,}")
# Parts of the texts; a page that repeats its address must not look different for it.
_SENT = ("script", "passwd", "tpircs", "dwssap")
# What an application adds to its answers, and a filter in front of it does not.
_TRACES = ("x-powered-by", "x-envoy-upstream-service-time", "x-kong-upstream-latency")
REFUSALS = frozenset({403, 406})
MIN_SILENCE = 10.0
SIMILAR_BASELINE, DIFFERENT_BODY = 0.9, 0.5

# Log-likelihood ratios times 1000 of one pair: ln(0.90/0.05), ln(0.10/0.95), and the limits
# ln(0.95/0.01), ln(0.05/0.99). Whole numbers, so that no rounding decides.
STEP_DIFF, STEP_SAME = 2890, -2251
UPPER, LOWER = 4554, -2986


def waf_values(rng: random.Random) -> dict[str, str]:
    """The trigger and its two controls, percent-encoded. No random part is used twice."""
    def nonce(size: int = 8) -> str:
        return "".join(rng.choice(_NONCE) for _ in range(size))

    trigger = quote(f"../../../../etc/passwd.{nonce()}<script>/*{nonce()}*/</script>", safe="")
    scrambled = f"..-..-..-..-tce-dwssap.{nonce()}<tpircs>/*{nonce()}*/</tpircs>"
    return {
        "trigger": trigger,
        "length_control": nonce(len(trigger)),  # as long as the trigger, and only letters and digits
        "character_control": quote(scrambled, safe=""),  # the same characters without the words
    }


def waf_next(pairs: Sequence[bool]) -> str:
    """What the pairs so far say (true: trigger and control differed): ``more``, ``filtering``,
    ``none`` or ``undecided``."""
    if len(pairs) < 2 or len(pairs) == 3:  # a third pair alone cannot reach a limit
        return "more"
    score = sum(STEP_DIFF if differs else STEP_SAME for differs in pairs)
    if score >= UPPER:
        return "filtering"
    if score <= LOWER:
        return "none"
    return "more" if len(pairs) < 4 else "undecided"


@dataclass(frozen=True)
class Outcome:
    """An answer without everything that belongs to one request only."""

    kind: str  # response | blocked | closed | silent | network_error
    status: int | None = None
    location: str = ""
    tokens: frozenset[str] = frozenset()
    from_cache: bool = False
    traces: frozenset[str] = frozenset()
    seconds: float = 0.0
    seen: Seen | None = None


def similarity(one: frozenset[str], other: frozenset[str]) -> float:
    return len(one & other) / len(one | other) if one or other else 1.0


def pair_differs(trigger: Outcome, control: Outcome, *, baseline: float) -> bool | None:
    """One sample of the test; ``None`` when the pair says nothing."""
    if "network_error" in (trigger.kind, control.kind) or control.kind != "response":
        return None
    if trigger.from_cache or control.from_cache:
        return None
    if trigger.kind != "response":  # turned away, cut off or left without an answer
        return True
    if (trigger.status, trigger.location) != (control.status, control.location):
        return True
    return baseline > SIMILAR_BASELINE and similarity(trigger.tokens, control.tokens) < DIFFERENT_BODY


def _outcome(seen: Seen, sent: Iterable[str]) -> Outcome:
    reply = seen.reply
    if reply.status is None:
        kind = {"timeout": "silent", "reset": "closed", "eof": "closed"}.get(reply.end, "network_error")
        return Outcome(kind, seconds=reply.seconds, seen=seen)
    text = seen.page.text if seen.page is not None else ""
    location = (reply.header("location") or "").partition("#")[0].partition("?")[0]
    own: set[str] = set()
    for piece in sent:
        location = location.replace(piece, "")
        plain = unquote(piece)
        own.update(word.lower() for form in (piece, plain, html.escape(plain)) for word in _WORDS.findall(form))
    words = {word.lower() for word in _WORDS.findall(text)}
    marks = (*_SENT, *(word for word in own if len(word) >= 8))
    cookies = {f"cookie:{name}" for name in seen.view.values.get("cookie_name", ())} if seen.view is not None else set()
    return Outcome(
        "blocked" if seen.refused else "response", reply.status, _IDENTIFIER.sub("", location),
        frozenset(word for word in words - own if not any(mark in word for mark in marks)), from_cache(reply),
        frozenset({*cookies, *(name for name in _TRACES if reply.header(name) is not None)}), reply.seconds, seen)


class _Undecided(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Comparison:
    def __init__(self, probe: OriginProbe) -> None:
        self.probe, self.rng = probe, secrets.SystemRandom()
        lead = probe.lead
        carrier = lead.carrier if lead is not None else ""
        # A page no shared cache stores. A path of its own otherwise: an answer that a cache keeps for
        # it reaches nobody.
        self.carried = bool(carrier) and probe.runner.refuse(carrier) is None
        self.address = carrier if self.carried else probe.url(probe.random_path())
        self.base: list[Outcome] = []
        self.pairs: list[bool] = []
        self.differing: list[tuple[Outcome, Outcome]] = []  # trigger and control of each such pair
        self.first: Seen | None = None
        self.triggered = False
        self.cached = False  # a shared cache answered instead of the site

    # --- one request --------------------------------------------------------------------------

    async def _send(self, which: str, name: str) -> Outcome:
        value = waf_values(self.rng)[which]
        sent = [self.probe.secret(piece) for piece in (name, value, *re.findall(r"[a-z0-9]{8}", unquote(value)))]
        timeout = None
        if which == "trigger":
            self.triggered = True
            times = [item.seconds for item in self.base]
            spread = median(abs(item - median(times)) for item in times)
            timeout = max(MIN_SILENCE, median(times) + 10 * spread)
        seen = await self.probe.fetch(f"{self.address}?{name}={value}", judged=False, timeout=timeout)
        self.first = self.first or seen
        if is_limited(seen.reply):
            raise _Undecided("rate-limit")
        found = _outcome(seen, sent)
        if which == "length_control":
            self._check_client(found)
        return found

    def _check_client(self, control: Outcome) -> None:
        """A harmless request that is suddenly turned away: the address of this client is blocked."""
        ordinary, pace = self.base[0].status if self.base else None, self.probe.pace
        pace.failures = pace.failures + 1 if control.status is None else 0
        if pace.failures > 1 and not self.triggered:
            self.conclude("undecided:unstable")
            raise HostStopped
        if control.kind == "blocked" or pace.failures > 1 or (
                self.triggered and control.status in REFUSALS and control.status != ordinary):
            self.conclude("undecided:client-refused")
            raise HostStopped(penalised=True)

    def _name(self) -> str:
        return self.rng.choice(_NONCE[:26]) + "".join(self.rng.choice(_NONCE) for _ in range(7))

    # --- the steps ----------------------------------------------------------------------------

    async def _baseline(self) -> float:
        for _ in range(BASELINES):
            self.base.append(await self._send("length_control", self._name()))
        if any(item.kind != "response" for item in self.base) or len(
                {(item.status, item.location) for item in self.base}) > 1:
            raise _Undecided("unstable")
        if (self.base[0].status or 0) >= 500:
            raise _Undecided("unstable")  # nothing works here, with or without a filter
        if self.carried and self.base[0].status != 200:
            raise _Undecided("parameter-refused")  # the page itself was a 200
        alike = min(similarity(self.base[one].tokens, self.base[two].tokens) for one, two in ((0, 1), (0, 2), (1, 2)))
        if alike < DIFFERENT_BODY:
            raise _Undecided("unstable")
        return alike

    async def _pair(self, baseline: float) -> bool | None:
        name = self._name()
        # The last pair ends with its control, which also shows whether this client is still served.
        first = len(self.pairs) == 3 or self.probe.left() <= 3 or self.rng.random() < 0.5
        found = {}
        for which in ("trigger", "length_control") if first else ("length_control", "trigger"):
            found[which] = await self._send(which, name)
        control = found["length_control"]
        if (control.status, control.location) != (self.base[0].status, self.base[0].location):
            return None  # the site itself changed its answer
        self.cached = self.cached or any(item.from_cache for item in found.values())
        differs = pair_differs(found["trigger"], control, baseline=baseline)
        if differs:
            self.differing.append((found["trigger"], control))
        return differs

    async def run(self) -> None:
        try:
            self.conclude(await self._result())
        except _Undecided as end:
            self.conclude(f"undecided:{end.reason}")
            if end.reason == "rate-limit":
                raise HostStopped from None

    async def _result(self) -> str:
        baseline = await self._baseline()
        while waf_next(self.pairs) == "more":
            if self.probe.left() < 2:
                raise _Undecided("cache" if self.cached else "budget")
            differs = await self._pair(baseline)
            if differs is not None:
                self.pairs.append(differs)
        verdict = waf_next(self.pairs)
        if verdict != "filtering":
            return "same" if verdict == "none" else "undecided:split"
        if sum(trigger.kind == "silent" for trigger, _ in self.differing) == 1:
            raise _Undecided("split")  # one request without an answer is no more than bad luck
        layer = self._layer()
        if self.probe.left() < 2:
            if self.probe.left():
                await self._send("length_control", self._name())
            return f"differs;layer={layer}"
        name = self._name()
        characters = await self._send("character_control", name)
        control = await self._send("length_control", name)
        if pair_differs(characters, control, baseline=baseline):
            return "characters;layer=unknown"
        return f"words;layer={layer}"

    def _layer(self) -> str:
        """`front` only if the application leaves traces that the refusals lack."""
        answered = [(trigger, control) for trigger, control in self.differing if trigger.status is not None]
        lacking = bool(answered) and all(
            control.traces and not trigger.traces & control.traces for trigger, control in answered)
        return "front" if lacking else "unknown"

    def conclude(self, value: str) -> None:
        """The result, with the answer that shows it: the first refusal, or the first answer of all."""
        shown = self.differing[0][0].seen if ";" in value else self.first
        if shown is not None:
            self.probe.add(shown, FIELD, value)


async def differential(probe: OriginProbe) -> bool:
    if probe.has_filter():
        raise NotApplicable  # what is in front has already shown itself
    comparison = _Comparison(probe)
    try:
        await comparison.run()
    except BudgetSpent:
        comparison.conclude("undecided:budget")
        raise
    return any(item.kind == "response" for item in comparison.base)


def one_per_edge(state: ServerInfoState, targets: Sequence[str]) -> set[str]:
    """The origins that are compared: one for all that share addresses, certificate and edge."""
    from bundleInspector.core.server_info.catalog import load_catalog
    from bundleInspector.core.server_info.report import judge_origin

    catalog, chosen = load_catalog(), dict[tuple[object, ...], str]()
    for origin in sorted(targets):
        addresses = peer_addresses(state, origin)
        tls: Mapping[str, object] = state.facts.hosts[origin].tls or {}
        edge = tuple(sorted(
            product for (layer, product), verdict in judge_origin(state, origin, catalog)[0].items()
            if layer == "edge" and verdict.level is not None))
        key = (tuple(sorted(addresses)), tls.get("fingerprint"), edge) if addresses else (origin,)
        chosen.setdefault(key, origin)
    return set(chosen.values())
