"""Which probes are sent, to whom, how many and when they stop.

Every request passes the gate, the pace and the budget of its origin in one place (``unit``), so no
probe group can go around them. What an answer showed is stored as soon as its group ends.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable, Collection, Iterable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from bundleInspector.config import ServerInfoConfig
from bundleInspector.core.runtime_observation import canonical_origin_identity
from bundleInspector.core.safe_http import can_form_request
from bundleInspector.core.security import is_session_ending_target, is_url_safe
from bundleInspector.core.server_info.catalog import CHALLENGE_SIGNATURES, load_catalog
from bundleInspector.core.server_info.facts import FactStore, ServerFact, fact_from_state
from bundleInspector.core.server_info.observer import ServerInfoObserver
from bundleInspector.core.server_info.probes import transport
from bundleInspector.core.server_info.probes.transport import RAW_CAP, Reply
from bundleInspector.core.server_info.state import SCAN_ROW, Row, ServerInfoState, probe_row
from bundleInspector.storage.atomic import AtomicCommitError, UnsafePathError

if TYPE_CHECKING:
    import httpx

    from bundleInspector.collector.scope import ScopePolicy
    from bundleInspector.core.rate_limiter import AdaptiveRateLimiter
    from bundleInspector.core.server_info.fusion import Verdict
    from bundleInspector.core.server_info.leads import Leads
    from bundleInspector.core.server_info.matching import ResponseView
    from bundleInspector.core.server_info.observer import _Response
    from bundleInspector.core.server_info.page_facts import Document
    from bundleInspector.storage.models import ServerEvidence

logger = logging.getLogger(__name__)
MAX_HOSTS_AT_ONCE = 4
RANDOM = "<random>"
KNOWN_LEVELS = frozenset({"high", "confirmed"})
# The site is not there: the answer comes from what is in front of it, or from a server that is overloaded.
OUT_OF_ORDER = frozenset({502, 503, 504})
_FILTERS = frozenset({"waf", "bot_protection"})
# Pages that say: this client was locked out.
LOCKOUTS = frozenset({"edge.body.wordfence-lockout"})
# What stops the scan itself; a failed probe never does.
INTEGRITY_ERRORS = (AtomicCommitError, UnsafePathError)


@dataclass(frozen=True)
class GroupSpec:
    name: str
    maximum: int  # requests or connections per origin
    minimum: int  # with fewer the group cannot conclude anything and is not started


# In the order they run. `dns` asks another server and `origin` another address: both come later.
ORIGIN_GROUPS = (
    GroupSpec("icon", 3, 1), GroupSpec("notfound", 2, 1), GroupSpec("range", 1, 1), GroupSpec("tls", 1, 1),
    GroupSpec("methods", 2, 1), GroupSpec("rawhttp", 4, 1), GroupSpec("h2", 1, 1), GroupSpec("tls_anomaly", 3, 1),
    GroupSpec("confirm", 4, 1), GroupSpec("graphql", 5, 1), GroupSpec("waf", 11, 9),
)


class OriginBudget:
    """Shares the limit of one origin between its groups. The same input gives the same shares."""

    def __init__(self, selected: Iterable[str], cap: int) -> None:
        wanted = set(selected)
        self._specs = {spec.name: spec for spec in ORIGIN_GROUPS if spec.name in wanted}
        self.granted: dict[str, int] = {}
        self.used: dict[str, int] = {}
        self.pool = max(cap, 0)
        for name, spec in self._specs.items():  # first the least each group needs
            if spec.minimum <= self.pool:
                self.granted[name] = spec.minimum
                self.pool -= spec.minimum
        for name, spec in self._specs.items():  # then up to its maximum, in the same order
            if name in self.granted:
                extra = min(spec.maximum - self.granted[name], self.pool)
                self.granted[name] += extra
                self.pool -= extra

    def open(self, name: str) -> bool:
        """Whether a group may start; what earlier groups gave back can make it possible late."""
        spec = self._specs.get(name)
        if spec is None:
            return False
        if name not in self.granted and spec.minimum <= self.pool:
            self.granted[name] = spec.minimum
            self.pool -= spec.minimum
        self.used.setdefault(name, 0)
        return name in self.granted

    def take(self, name: str) -> bool:
        """Called right before a request or a connection."""
        if name not in self.granted or self.used[name] >= self._specs[name].maximum:
            return False
        if self.used[name] == self.granted[name]:
            if not self.pool:
                return False
            self.pool -= 1
            self.granted[name] += 1
        self.used[name] += 1
        return True

    def left(self, name: str) -> int:
        """How many more requests a group that is running can send."""
        if name not in self.granted:
            return 0
        return min(self._specs[name].maximum - self.used[name], self.granted[name] - self.used[name] + self.pool)

    def close(self, name: str) -> None:
        if name in self.granted:
            self.pool += self.granted[name] - self.used[name]
            self.granted[name] = self.used[name]


def refuse_reason(url: str, *, scope: ScopePolicy, contacted: frozenset[str]) -> str | None:
    """Why nothing may be sent to ``url``. Asked again before every request and at every redirect."""
    if not is_url_safe(url)[0] or not can_form_request(url, None):
        return "url"
    if is_session_ending_target(url):
        return "session_ending"
    if not (scope.is_allowed(url) and scope.is_first_party(url)):
        return "scope"
    if canonical_origin_identity(url) not in contacted:
        return "not_contacted"
    return None


def peer_addresses(state: ServerInfoState, origin: str) -> set[str]:
    """The addresses the scan was connected to for an origin."""
    host = state.facts.hosts.get(origin)
    facts: Collection[ServerFact] = host.facts.values() if host is not None else ()
    return {fact.value for fact in facts if fact.kind == "peer_address"}


class ProbeOwnerGone(Exception):
    """The job that probed for all others did not finish."""


class ServerProbeCache:
    """Shared by the jobs of one run: an origin two targets have in common is probed once."""

    def __init__(self) -> None:
        self._results: dict[Any, asyncio.Future[Any]] = {}

    async def run_once(self, key: Any, factory: Callable[[], Awaitable[Any]]) -> tuple[Any, bool]:
        """The result, and whether this caller produced it."""
        while True:
            future = self._results.get(key)
            if future is None:
                break
            try:
                return await asyncio.shield(future), False
            except ProbeOwnerGone:
                continue  # this job takes over
        future = asyncio.get_running_loop().create_future()
        self._results[key] = future
        try:
            result = await factory()
        except BaseException:  # a timeout or a cancelled job; the next one starts again
            del self._results[key]
            future.set_exception(ProbeOwnerGone())
            future.exception()  # nobody has to wait for it
            raise
        future.set_result(result)
        return result, True


# --- how a group ends ---------------------------------------------------------------------------


class HostStopped(Exception):
    """An answer after which nothing more is sent to the host."""

    def __init__(self, *, penalised: bool = False) -> None:
        super().__init__("the host refuses probes")
        self.penalised = penalised


class BudgetSpent(Exception):
    """The limit of the origin leaves no further request."""


class NotApplicable(Exception):
    """There is nothing this group could be sent to."""


class NotTrusted(Exception):
    """The certificate of the origin was not accepted, so no ordinary request can reach it. That says
    nothing about whether the host refuses probes."""


@dataclass
class HostPace:
    """What all origins of one host share."""

    ended: float | None = None  # when the last probe was over
    failures: int = 0  # ordinary requests in a row without an answer, or without one of the site
    stopped: bool = False


@dataclass
class Probed:
    """What one origin's probes left behind, in a form several jobs can store."""

    facts: list[dict[str, Any]] = field(default_factory=list)
    tls: list[dict[str, Any]] = field(default_factory=list)
    notes: set[str] = field(default_factory=set)
    rows: dict[str, Row] = field(default_factory=dict)


@dataclass
class Seen:
    """An answer and everything that was read from it."""

    reply: Reply
    response: _Response | None = None
    view: ResponseView | None = None
    page: Document | None = None

    @property
    def signatures(self) -> set[str]:
        return self.response.signatures if self.response is not None else set()

    @property
    def refused(self) -> bool:
        """It is the page or the mark of something that turns clients away."""
        return self.response is not None and (
            self.response.blocked or not CHALLENGE_SIGNATURES.isdisjoint(self.response.signatures))


class OriginProbe:
    """One origin while it is probed; the groups see nothing else of the scan."""

    def __init__(self, runner: ProbeRunner, origin: str, pace: HostPace, groups: Sequence[str]) -> None:
        self.runner, self.origin, self.pace, self.groups = runner, origin, pace, tuple(groups)
        parts = urlsplit(origin)
        self.scheme, self.host = parts.scheme, parts.hostname or ""
        self.port = parts.port or (443 if parts.scheme == "https" else 80)
        self.catalog = load_catalog()
        self.group = ""
        rows = runner.state.probed.get(origin, {})
        self.budget = OriginBudget(self.groups, runner.config.max_requests_per_origin - sum(
            row["requests"] for row in rows.values()))
        self.result = Probed()
        self.missing_is_404 = self.lead is not None and self.lead.missing
        self._not_trusted = False
        self._tokens: list[str] = []
        self._scratch = ServerInfoState(ServerInfoConfig())
        self.observer = ServerInfoObserver(self._scratch, lambda: runner.scope())

    @property
    def lead(self) -> Leads | None:
        return self.runner.state.leads.get(self.origin)

    @property
    def lane(self) -> str:
        return f"probe_{self.group}"

    @property
    def host_header(self) -> str:
        """As a browser writes it: without the port the scheme implies."""
        name = f"[{self.host}]" if ":" in self.host else self.host
        return name if self.port == {"http": 80, "https": 443}.get(self.scheme) else f"{name}:{self.port}"

    def url(self, path: str) -> str:
        return f"{self.scheme}://{self.host_header}{path}"

    # --- addresses ------------------------------------------------------------------------------

    def random_path(self) -> str:
        """A path nobody asks for: an error stored for it in a shared cache reaches no one."""
        token = secrets.token_hex(8)
        for prefix in self.runner.scope().config.allowed_paths or [""]:
            path = f"{prefix.rstrip('/')}/{token}" if prefix.startswith("/") or not prefix else ""
            if path and self.runner.refuse(self.url(path)) is None:
                self._tokens.append(token)
                return path
        raise NotApplicable

    def secret(self, token: str = "") -> str:
        """A random text of a request; it does not reach the report."""
        self._tokens.append(token or secrets.token_hex(8))
        return self._tokens[-1]

    # --- sending --------------------------------------------------------------------------------

    def left(self) -> int:
        """How many more requests the running group can send."""
        return self.budget.left(self.group)

    @asynccontextmanager
    async def unit(self, url: str) -> AsyncIterator[None]:
        """Everything that has to happen around one request or connection."""
        if self.runner.refuse(url) is not None:
            raise NotApplicable
        await self._wait(url)
        if self.runner.refuse(url) is not None:
            raise NotApplicable
        if not self.budget.take(self.group):
            raise BudgetSpent
        self.result.rows[self.group]["requests"] += 1
        try:
            yield
        finally:
            self.pace.ended = asyncio.get_running_loop().time()

    async def _wait(self, url: str) -> None:
        await self.runner.limiter().acquire(url)
        if self.pace.ended is not None:
            left = self.pace.ended + self.runner.config.probe_interval_s - asyncio.get_running_loop().time()
            if left > 0:
                await asyncio.sleep(left)

    async def fetch(
        self, url: str, headers: Sequence[tuple[str, str]] = (), *, method: str = "GET", content: bytes | None = None,
        limit: int = RAW_CAP, sudden: Collection[int] = (), judged: bool = True, timeout: float | None = None,
    ) -> Seen:
        """An ordinary request and what its answer shows.

        ``sudden``: refusals that are aimed at this client, because it got an ordinary answer from such
        an address before. ``judged`` is false for the group that compares refusals itself.
        """
        if self._not_trusted:
            raise NotTrusted
        async with self.unit(url):
            most = self.runner.config.probe_timeout_s
            reply = await transport.request(
                self.runner.client, method, url, headers, content=content, limit=limit,
                timeout=most if timeout is None else min(timeout, most))
        if reply.end == "untrusted":
            self._not_trusted = True
            raise NotTrusted
        await self._report(url, reply, ordinary=True)
        seen = self.read(url, reply)
        if judged:
            self._judge(seen, sudden)
        return seen

    async def send_bytes(
        self, url: str, payload: bytes, wait: Callable[[bytes], float | None], *, tls: bool, farewell: bytes = b"",
        protocols: Sequence[str] = ("http/1.1",), chosen: str | None = None,
    ) -> tuple[bytes, str]:
        """Exact bytes on a connection of their own; nothing about the answer is judged here. With
        ``chosen`` they are sent only if the server picks that protocol."""
        timeout = self.runner.config.probe_timeout_s
        async with self.unit(url):
            try:
                stream = await transport.connect(
                    self.host, self.port, context=transport.unverified_context(*protocols) if tls else None,
                    timeout=timeout)
            except transport.NETWORK_ERRORS as error:
                return b"", "refused" if isinstance(error.__cause__, ssl.SSLError) else "connect"
            if chosen is not None and transport.protocol_of(stream) != chosen:
                await stream.aclose()
                return b"", "refused"
            return await transport.exchange(stream, payload, wait, timeout=timeout, farewell=farewell)

    async def ask(self, path: str, *, host: bool = True, also: Sequence[str] = (), **line: Any) -> Seen:
        """A request no browser sends, written by hand. The answer to it is a refusal more often than
        not, so only a request limit stops the host."""
        url = self.url(path)
        payload = transport.raw_request(
            self.host_header if host else None, path, user_agent=self.runner.user_agent, **line)
        raw, end = await self.send_bytes(url, payload, transport.reply_wait, tls=self.scheme == "https")
        reply = transport.parse_raw_reply(raw, end)
        await self._report(url, reply, ordinary=False)
        seen = self.read(url, reply, ordinary=False, also=also)
        if is_limited(reply):
            raise HostStopped
        return seen

    async def _report(self, url: str, reply: Reply, *, ordinary: bool) -> None:
        """Tell the pace of the scan. 501 and 505 are what a malformed request asks for."""
        status = reply.status or 0
        if status == 429 or (status >= 500 and (ordinary or status not in {501, 505})):
            await self.runner.limiter().record_error(url, status)
        elif status:
            await self.runner.limiter().record_success(url)

    def _judge(self, seen: Seen, sudden: Collection[int]) -> None:
        reply = seen.reply
        if is_limited(reply) or seen.refused:
            raise HostStopped(penalised=not LOCKOUTS.isdisjoint(seen.signatures))
        if reply.status is None or reply.status in OUT_OF_ORDER:
            self.pace.failures += 1
            if self.pace.failures > 1:
                raise HostStopped
            return
        self.pace.failures = 0
        if reply.status in sudden:
            raise HostStopped(penalised=True)

    # --- facts ----------------------------------------------------------------------------------

    def read(self, url: str, reply: Reply, *, ordinary: bool = True, also: Sequence[str] = ()) -> Seen:
        """Facts of an answer, read by the code that reads the responses of the scan."""
        if reply.status is None:
            seen = self.bare(url, reply)
            if reply.raw and seen.view is not None:
                # No status line came with it: the text is all there is to compare.
                seen.view.values["body"] = [reply.raw.decode("utf-8", "replace")]
            return seen
        found = self.observer.observe_reply(
            self.lane, url, reply.status, reply.headers, reply.phrase, reply.body, ordinary=ordinary, also=also)
        return Seen(reply, *found) if found is not None else Seen(reply)

    def add(self, seen: Seen, name: str, value: str, *, from_edge: bool = False) -> dict[str, str]:
        """A result the catalogue compares, together with the answer it was read from."""
        response, view = seen.response, seen.view
        if response is None or view is None:
            return {}
        return self.observer.add_probe_value(response, name, value, view, self.catalog, from_edge=from_edge)

    def joint(self, name: str) -> set[str]:
        """Signatures that several results of the running group satisfy together."""
        from bundleInspector.core.server_info.matching import joint_signatures

        host = self._scratch.facts.hosts.get(self.origin)
        found = joint_signatures(host.facts.values(), self.catalog) if host is not None else {}
        return {identifier for (field, _), names in found.items() if field == name for identifier in names}

    def bare(self, url: str, reply: Reply | None = None) -> Seen:
        """What is no HTTP response: a connection that was accepted, or refused by an alert."""
        found = self.observer.bare_response(self.lane, url)
        reply = reply or Reply(b"", "complete")
        return Seen(reply, *found) if found is not None else Seen(reply)

    def flush(self) -> None:
        """Hand over what the group found, without the random texts it sent."""
        store, self._scratch.facts = self._scratch.facts, FactStore()
        host = store.hosts.get(self.origin)
        if host is None:
            return
        for fact in host.facts.values():
            state = fact.to_state()
            for name in ("field", "value", "sample_url"):
                for token in self._tokens:
                    state[name] = state[name].replace(token, RANDOM)
            self.result.facts.append(state)
            self.runner.state.facts.add(fact_from_state(state))
        if host.tls is not None:
            self.result.tls.append(host.tls)
            self.runner.state.facts.add_tls(self.origin, dict(host.tls))

    def note(self, name: str) -> None:
        self.result.notes.add(name)
        self.runner.state.probe_notes.setdefault(self.origin, set()).add(name)

    # --- what is known --------------------------------------------------------------------------

    def verdicts(self) -> tuple[dict[tuple[str, str], Verdict], dict[str, ServerEvidence]]:
        """What is known so far, from the scan and from the probe groups that already ran."""
        from bundleInspector.core.server_info.report import judge_origin

        return judge_origin(self.runner.state, self.origin, self.catalog)

    def knows_front(self, layers: Collection[str], *, behaviour: bool = True) -> bool:
        """Whether what answers first is known well enough, and by more than its name if asked."""
        verdicts, evidence = self.verdicts()
        return any(
            layer in layers and verdict.level in KNOWN_LEVELS
            and (not behaviour or any(evidence[source].kind == "behaviour" for source in verdict.sources))
            for (layer, _), verdict in verdicts.items())

    def has_filter(self) -> bool:
        """Whether something that turns requests away has shown itself."""
        verdicts, evidence = self.verdicts()
        return any(entry.family == "block_page" for entry in evidence.values()) or any(
            verdict.level is not None and self.catalog.products[product].slot in _FILTERS
            for (_, product), verdict in verdicts.items())

    def has_family(self, seen: Seen, family: str) -> bool:
        return any(self.catalog.signatures[identifier].family == family for identifier in seen.signatures)

    def offers_h2(self) -> bool | None:
        """Whether the server chose HTTP/2 when it was offered; ``None`` if that was not asked."""
        row = self.runner.state.probed.get(self.origin, {}).get("tls")
        if row is None or row["outcome"] != "completed":
            return None
        host = self.runner.state.facts.hosts.get(self.origin)
        return host is not None and any(
            fact.kind == "http_version" and fact.value == "HTTP/2" for fact in host.facts.values())

    # --- running --------------------------------------------------------------------------------

    async def run(self) -> Probed:
        rows = self.runner.state.probed.setdefault(self.origin, {})
        for name in self.groups:
            sent = rows.get(name, {}).get("requests", 0)
            if self.pace.stopped:
                rows[name] = probe_row(sent, "stopped", "blocked_by_edge")
            elif not self.budget.open(name):
                rows[name] = probe_row(sent, "skipped", "probe_budget")
            else:
                # Written before the first request: what was sent stays known if the scan ends here.
                rows[name] = self.result.rows[name] = probe_row(sent, "stopped", "probe_deadline")
                self.group = name
                outcome, reason = await self._run_group(name)
                rows[name].update(outcome=outcome, reason_code=reason)
                self.budget.close(name)
            self.result.rows[name] = rows[name]
        return self.result

    async def _run_group(self, name: str) -> tuple[str, str | None]:
        from bundleInspector.core.server_info.probes.groups import GROUPS

        before = self.result.rows[name]["requests"]
        try:
            answered = await GROUPS[name](self)
        except NotApplicable:
            return ("completed" if self.result.rows[name]["requests"] > before else "skipped"), None
        except NotTrusted:
            return ("failed" if self.result.rows[name]["requests"] > before else "skipped"), None
        except BudgetSpent:
            return "stopped", "probe_budget"
        except HostStopped as stop:
            self.pace.stopped = True
            if stop.penalised:
                self.note("client_penalised")
            return "stopped", "blocked_by_edge"
        except INTEGRITY_ERRORS:
            raise
        except Exception as error:
            logger.warning("server probe %s failed: %s", name, type(error).__name__)
            return "failed", "internal_error"
        finally:
            self.flush()
        return ("completed" if answered else "failed"), None


def is_limited(reply: Reply) -> bool:
    return reply.status == 429 or (reply.status == 503 and reply.header("retry-after") is not None)


# --- the whole scan -----------------------------------------------------------------------------


class ProbeRunner:
    """All probes of one scan. ``run`` ends early only when the scan itself has to."""

    def __init__(
        self, state: ServerInfoState, *, scope: Callable[[], ScopePolicy], limiter: Callable[[], AdaptiveRateLimiter],
        user_agent: str, cache: ServerProbeCache, save: Callable[[], Awaitable[None]],
        excluded: Callable[[str], bool] = lambda url: False, requests: Iterable[tuple[str, str]] = (),
        progress: Callable[[str], None] = lambda text: None,
    ) -> None:
        self.state, self.config = state, state.config
        self.scope, self.limiter, self.user_agent = scope, limiter, user_agent
        self.cache = cache
        self.requests = sorted(set(requests))  # method and URL of what the browser asked for
        self._save, self._excluded, self.progress = save, excluded, progress
        self.contacted: frozenset[str] = frozenset()
        self._first_of_address: dict[tuple[tuple[str, ...], int], str] = {}
        self.client: httpx.AsyncClient

    def refuse(self, url: str) -> str | None:
        return refuse_reason(url, scope=self.scope(), contacted=self.contacted)

    def targets(self) -> tuple[list[str], list[str]]:
        """Origins to probe, seeds first, and the ones over the limit."""
        seeds = self.state.facts.seeds
        known = sorted(
            (origin for origin in self.contacted
             if self.refuse(f"{origin}/") in (None, "scope") and self._is_own(origin) and not self._excluded(f"{origin}/")),
            key=lambda origin: (origin not in seeds, origin))
        return known[:self.config.max_origins], known[self.config.max_origins:]

    def _is_own(self, origin: str) -> bool:
        """The host is the scanned site's; a scope of single paths still leaves room under them."""
        scope = self.scope()
        return scope.is_first_party(f"{origin}/") and (
            scope.is_allowed(f"{origin}/") or any(
                scope.is_allowed(f"{origin}{path}") for path in scope.config.allowed_paths))

    def _address_of(self, origin: str) -> tuple[tuple[str, ...], int]:
        parts = urlsplit(origin)
        return tuple(sorted(peer_addresses(self.state, origin))) or (parts.hostname or "",), parts.port or 0

    def asks_address(self, origin: str) -> bool:
        """Whether this origin is the one that asks what all names of an address answer alike."""
        return self._first_of_address.setdefault(self._address_of(origin), origin) == origin

    def pending(self, origin: str, groups: Iterable[str]) -> list[str]:
        """Groups a resumed scan still has to run."""
        rows = self.state.probed.get(origin, {})
        return [
            group for group in groups
            if group not in rows or rows[group]["outcome"] == "failed" or rows[group]["reason_code"] == "probe_deadline"
        ]

    async def run(self) -> None:
        self.contacted = frozenset(origin for origin, host in self.state.facts.hosts.items() if host.responses)
        selected = [spec.name for spec in ORIGIN_GROUPS if spec.name in self.state.probe_groups]
        targets, left_out = self.targets()
        for origin in targets:  # settled before the hosts are asked at the same time
            self.asks_address(origin)
        for origin in left_out:
            rows = self.state.probed.setdefault(origin, {})
            for group in selected:
                rows.setdefault(group, probe_row(0, "skipped", "probe_budget"))
        self.client = transport.build_probe_client(self.user_agent, connections=MAX_HOSTS_AT_ONCE)
        try:
            async with self.client:
                await self._probe_hosts(targets, selected)
                await self._probe_names(targets)
        except asyncio.CancelledError:
            self._close(targets, selected)
            raise

    def _close(self, targets: Iterable[str], groups: Iterable[str]) -> None:
        """What the end of the time left undone; a resumed scan does it."""
        for origin in targets:
            rows = self.state.probed.setdefault(origin, {})
            for group in groups:
                rows.setdefault(group, probe_row(0, "skipped", "probe_deadline"))
        if "dns" in self.state.probe_groups:
            self.state.probed.setdefault(SCAN_ROW, {}).setdefault("dns", probe_row(0, "skipped", "probe_deadline"))

    async def _probe_hosts(self, targets: Sequence[str], selected: Sequence[str]) -> None:
        if not selected:
            return
        from bundleInspector.core.server_info.probes.waf_test import one_per_edge

        hosts: dict[str, list[str]] = {}
        for origin in targets:
            hosts.setdefault(urlsplit(origin).hostname or "", []).append(origin)
        if "waf" in selected:
            tested = one_per_edge(self.state, targets)
            for origin in targets:
                if origin not in tested:
                    self.state.probed.setdefault(origin, {}).setdefault("waf", probe_row(0, "skipped"))
        slots, done = asyncio.Semaphore(MAX_HOSTS_AT_ONCE), 0

        async def one_host(origins: Sequence[str]) -> None:
            nonlocal done
            async with slots:
                pace = HostPace()
                for origin in origins:
                    await self._probe_origin(origin, pace, selected)
                done += 1
                self.progress(f"server information: {done}/{len(hosts)} hosts")

        self.progress(f"server information: 0/{len(hosts)} hosts")
        # Waited for together: a failure that ends the scan must not leave the others running alone.
        results = await asyncio.gather(*(one_host(origins) for origins in hosts.values()), return_exceptions=True)
        for error in results:
            if isinstance(error, INTEGRITY_ERRORS):
                raise error
        for error in results:
            if isinstance(error, BaseException):
                logger.warning("server probes of a host failed: %s", type(error).__name__)
                self.state.mark_incomplete("internal_error")

    async def _probe_origin(self, origin: str, pace: HostPace, selected: Sequence[str]) -> None:
        groups = self.pending(origin, selected)
        if not groups:
            return
        # The gate of this job comes before the shared result: another target's scope is another one.
        if self.refuse(f"{origin}/") not in (None, "scope") or not self._is_own(origin):
            return
        found, own = await self.cache.run_once(
            (origin, tuple(groups)), OriginProbe(self, origin, pace, groups).run)
        if not own:
            self._take_over(origin, found)
        await self.save()

    def _take_over(self, origin: str, found: Probed) -> None:
        """Store what another job of this run learned, so that this job is complete on its own."""
        for fact in found.facts:
            self.state.facts.add(fact_from_state(fact))
        for tls in found.tls:
            self.state.facts.add_tls(origin, dict(tls))
        if found.notes:
            self.state.probe_notes.setdefault(origin, set()).update(found.notes)
        self.state.probed.setdefault(origin, {}).update({group: dict(row) for group, row in found.rows.items()})

    async def _probe_names(self, targets: Sequence[str]) -> None:
        """Names and addresses, once every origin has been asked."""
        if "dns" in self.state.probe_groups and self.pending(SCAN_ROW, ["dns"]):
            from bundleInspector.core.server_info.probes.domains import look_up_domains

            await self._whole_scan("dns", look_up_domains)
            await self.save()
        if "origin" in self.state.probe_groups:
            from bundleInspector.core.server_info.probes.origin_leads import compare_origins

            await compare_origins(self, targets)
            await self.save()

    async def _whole_scan(self, group: str, action: Callable[[ProbeRunner, Row], Awaitable[None]]) -> None:
        row = self.state.probed.setdefault(SCAN_ROW, {}).setdefault(group, probe_row(0, "stopped", "probe_deadline"))
        row.update(outcome="stopped", reason_code="probe_deadline")
        try:
            await action(self, row)
        except INTEGRITY_ERRORS:
            raise
        except Exception as error:
            logger.warning("server probe %s failed: %s", group, type(error).__name__)
            row.update(outcome="failed", reason_code="internal_error")

    async def save(self) -> None:
        """Write the checkpoint. The end of the time does not cut a write that has started."""
        task = asyncio.ensure_future(self._save())
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            await asyncio.wait({task})
            if not task.cancelled() and (error := task.exception()) is not None:
                raise error from None
            raise
