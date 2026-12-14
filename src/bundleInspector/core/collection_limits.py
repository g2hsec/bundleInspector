"""Which collection limits a URL is subject to (F-05 "first-party unbounded collection").

A URL that is in scope (``ScopePolicy.is_allowed``) and first-party (``ScopePolicy.is_first_party``)
is collected without the policy limits a user or a constant puts on detection coverage: the
redirect count (``crawler.max_redirects`` and the source map resolver's own 5-hop bound), the body
size (``crawler.max_file_size`` and the 10 MiB source map bound) and the request spacing
(``crawler.rate_limit``). Third-party and out-of-scope URLs keep every limit unchanged.

The protections that stay are those a browser shares or that are always reported: redirect loop
detection and the WHATWG 20-hop ceiling (``core.safe_http.RedirectChain``), the per-request
timeout, server-directed retries (429/503 ``Retry-After``), ``crawler.max_concurrent``, and a
storage ceiling (:data:`FIRST_PARTY_STORAGE_CEILING_BYTES`) whose crossing is reported as
:data:`STORAGE_CEILING_CODE`.

``crawler.first_party_unbounded = false`` (CLI ``--bounded-first-party``) turns the policy off: every
decision then equals the bounded behaviour, so a scan reproduces its previous output.

The decision is computed from the URL's host and path alone, before any request, and is made per
redirect hop (a first-party URL may redirect to a third-party CDN). Content-based vendor detection is
deliberately not consulted: it is only available after a download, and a misclassification would
re-impose a limit and lose coverage.
"""

from __future__ import annotations

import inspect
import threading
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING, Any, Final, Literal, Protocol

from bundleInspector.core.safe_http import RedirectChain
from bundleInspector.core.source_limits import (
    CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX,
    SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX,
)
from bundleInspector.core.url_utils import safe_urlparse

if TYPE_CHECKING:
    from bundleInspector.config import CrawlerConfig

__all__ = [
    "BYPASS_NOTE_CODE",
    "BypassKind",
    "BypassLedger",
    "CollectionLimitPolicy",
    "FIRST_PARTY_SOURCEMAP_BYTES",
    "FIRST_PARTY_STORAGE_CEILING_BYTES",
    "LARGE_BODY_CONCURRENCY",
    "LARGE_BODY_SPOOL_BYTES",
    "MAX_REPORTED_UNBOUNDED_HOSTS",
    "STATIC_SNAPSHOT_MAX_BYTES",
    "STORAGE_CEILING_CODE",
    "ScopeView",
    "analysis_unbounded",
    "first_party_storage_ceiling",
]

# Protection ceiling of one first-party asset body: the largest artifact the chunked artifact store
# (F05-4) seals. It keeps one pathological response from exhausting the disk and the analysis
# worker. Crossing it is never silent: the asset is reported as `STORAGE_CEILING_CODE`.
FIRST_PARTY_STORAGE_CEILING_BYTES: Final = CHUNKED_SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
# Source maps are parsed whole in memory; a first-party map may use the full single-artifact budget.
FIRST_PARTY_SOURCEMAP_BYTES: Final = SOURCE_ARTIFACT_PLAINTEXT_BYTES_MAX
# A first-party download body beyond this size is spooled to disk while it is received.
LARGE_BODY_SPOOL_BYTES: Final = 16 * 1024 * 1024
# Downloads larger than `LARGE_BODY_SPOOL_BYTES` that may be in flight at once.
LARGE_BODY_CONCURRENCY: Final = 2
# A static page whose HTML exceeds this size is not kept in the in-flight checkpoint snapshot (the
# checkpoint envelope holds 64 MiB); a resumed run fetches the page again instead.
STATIC_SNAPSHOT_MAX_BYTES: Final = 32 * 1024 * 1024
# The note lists at most this many unbounded hosts (sorted); the total is reported beside them.
MAX_REPORTED_UNBOUNDED_HOSTS: Final = 32
# Hosts tracked for the note: a bound on memory, far above any scope a scan covers.
_MAX_TRACKED_HOSTS: Final = 4096

BYPASS_NOTE_CODE: Final = "first_party_limits_bypassed"
STORAGE_CEILING_CODE: Final = "first_party_asset_storage_ceiling"

BypassKind = Literal["size", "redirect_hop", "unpaced", "throttle_retry"]
_BYPASS_COUNTERS: Final[tuple[str, ...]] = (
    "assets_over_default_size",
    "largest_bytes",
    "redirect_hops_uncounted",
    "unpaced_requests",
    "server_throttle_retries",
)
_MAX_COUNTER: Final = (1 << 63) - 1


def first_party_storage_ceiling() -> int:
    """The current protection ceiling (read at call time so a test can lower it)."""
    return int(FIRST_PARTY_STORAGE_CEILING_BYTES)


def analysis_unbounded(crawler: CrawlerConfig, is_first_party: object) -> bool:
    """Whether an asset's analysis uses the first-party budgets (F-05 §10).

    The analysis layer's form of `CollectionLimitPolicy.unbounded`: an analyzed asset passed the
    scope when it was collected, and its ``JSAsset.is_first_party`` (which every analysis payload
    and worker request carries) records the first-party decision, so a worker without a scope
    decides exactly as its controller does.
    """
    return is_first_party is True and bool(crawler.first_party_unbounded)


class ScopeView(Protocol):
    """The two scope decisions the policy combines (``collector.scope.ScopePolicy``)."""

    def is_allowed(self, url: str) -> bool: ...

    def is_first_party(self, url: str) -> bool: ...


def _host(url: str) -> str:
    try:
        return (safe_urlparse(url).hostname or "").lower()
    except (TypeError, ValueError):
        return ""


def _counter(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(0, min(value, _MAX_COUNTER))


class BypassLedger:
    """What the unbounded policy let through, for the `first_party_limits_bypassed` note.

    Shared by every policy view of one scan (`CollectionLimitPolicy.bind_scope`). A resumed scan
    restores the counters of its checkpoint as a baseline (`restore`), which replaces - never adds
    to - an earlier baseline, so probing one checkpoint twice cannot double count.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts = dict.fromkeys(_BYPASS_COUNTERS, 0)
        self._baseline = dict.fromkeys(_BYPASS_COUNTERS, 0)
        self._sized_urls: set[str] = set()
        self._hosts: set[str] = set()
        self._baseline_hosts: set[str] = set()
        self._baseline_host_total = 0

    def record(self, kind: BypassKind, url: str, amount: int = 1) -> None:
        amount = _counter(amount)
        host = _host(url)
        with self._lock:
            if kind == "size":
                if url in self._sized_urls:
                    return
                self._sized_urls.add(url)
                self._counts["assets_over_default_size"] += 1
                self._counts["largest_bytes"] = max(self._counts["largest_bytes"], amount)
            elif amount <= 0:
                return
            elif kind == "redirect_hop":
                self._counts["redirect_hops_uncounted"] += amount
            elif kind == "unpaced":
                self._counts["unpaced_requests"] += amount
            elif kind == "throttle_retry":
                self._counts["server_throttle_retries"] += amount
            else:
                return
            if host and (host in self._hosts or len(self._hosts) < _MAX_TRACKED_HOSTS):
                self._hosts.add(host)

    def restore(self, details: Mapping[str, Any]) -> None:
        """Adopt the counters of a restored note as the baseline of this run."""
        hosts = details.get("unbounded_hosts")
        restored_hosts = {
            host for host in hosts if isinstance(host, str) and host
        } if isinstance(hosts, list) else set()
        with self._lock:
            self._baseline = {name: _counter(details.get(name)) for name in _BYPASS_COUNTERS}
            self._baseline_hosts = restored_hosts
            self._baseline_host_total = max(
                _counter(details.get("unbounded_hosts_total")), len(restored_hosts)
            )

    def note_details(self) -> dict[str, Any] | None:
        """The note's details, or None when the policy let nothing through."""
        with self._lock:
            totals = {
                name: min(_MAX_COUNTER, self._counts[name] + self._baseline[name])
                for name in _BYPASS_COUNTERS
                if name != "largest_bytes"
            }
            totals["largest_bytes"] = max(
                self._counts["largest_bytes"], self._baseline["largest_bytes"]
            )
            hosts = sorted(self._hosts | self._baseline_hosts)
            host_total = max(len(hosts), self._baseline_host_total)
        if not any(totals.values()):
            return None
        details: dict[str, Any] = {name: totals[name] for name in _BYPASS_COUNTERS}
        details["unbounded_hosts"] = hosts[:MAX_REPORTED_UNBOUNDED_HOSTS]
        details["unbounded_hosts_total"] = host_total
        details["coverage_preserved"] = True
        return details


class CollectionLimitPolicy:
    """Per-URL limit decisions of one scan (F-05 §5).

    ``scope`` is consulted live: the orchestrator adds the seed domains to its scope after it was
    constructed, so a policy built with the orchestrator's ``ScopePolicy`` sees them. Without a
    scope no URL can be judged first-party, so every URL keeps its limits. The local policy
    (``for_local``) judges local input, which the user named and is therefore first-party.
    """

    def __init__(
        self,
        crawler: CrawlerConfig,
        scope: ScopeView | None,
        *,
        ledger: BypassLedger | None = None,
        local: bool = False,
    ) -> None:
        self._crawler = crawler
        self._scope = scope
        self._local = local
        self.ledger = ledger if ledger is not None else BypassLedger()

    @classmethod
    def for_local(cls, crawler: CrawlerConfig) -> CollectionLimitPolicy:
        """The policy of local analysis: input the user named is first-party."""
        return cls(crawler, None, local=True)

    def bind_scope(self, scope: ScopeView | None) -> CollectionLimitPolicy:
        """This policy judged against ``scope``, sharing the bypass ledger."""
        if scope is self._scope:
            return self
        return CollectionLimitPolicy(self._crawler, scope, ledger=self.ledger, local=self._local)

    @property
    def enabled(self) -> bool:
        return bool(self._crawler.first_party_unbounded)

    @property
    def scope(self) -> ScopeView | None:
        return self._scope

    @property
    def default_max_bytes(self) -> int:
        """The bounded body limit (``crawler.max_file_size``)."""
        return int(self._crawler.max_file_size)

    @property
    def storage_ceiling(self) -> int:
        return first_party_storage_ceiling()

    def local_unbounded(self) -> bool:
        """Whether local input is collected without the size bound."""
        return self.enabled

    def unbounded(self, url: str) -> bool:
        """Whether ``url`` is collected without the policy limits."""
        if not self.enabled or not isinstance(url, str):
            return False
        if self._local:
            return True
        if self._scope is None:
            return False
        try:
            parsed = safe_urlparse(url)
            if (parsed.scheme or "").lower() not in {"http", "https"} or not parsed.hostname:
                return False
            return bool(self._scope.is_allowed(url) and self._scope.is_first_party(url))
        except (TypeError, ValueError):
            return False

    def hop_counts(self, source_url: str, target_url: str) -> bool:
        """Whether the redirect hop ``source_url`` -> ``target_url`` counts toward a redirect limit."""
        return not (self.unbounded(source_url) and self.unbounded(target_url))

    def max_body_bytes(self, url: str) -> int:
        """The decoded-body limit of ``url``: the storage ceiling when unbounded."""
        if self.unbounded(url):
            return max(self.default_max_bytes, self.storage_ceiling)
        return self.default_max_bytes

    def max_local_bytes(self) -> int:
        """The body limit of one local input file."""
        if self.local_unbounded():
            return max(self.default_max_bytes, self.storage_ceiling)
        return self.default_max_bytes

    def max_sourcemap_bytes(self, url: str | None, bounded_limit: int) -> int:
        """The body limit of a source map at ``url`` (or inline in the asset at ``url``)."""
        if url is not None and self.unbounded(url):
            return max(bounded_limit, FIRST_PARTY_SOURCEMAP_BYTES)
        return bounded_limit

    def max_local_sourcemap_bytes(self, bounded_limit: int) -> int:
        """The body limit of a local source map (local input is first-party)."""
        if self.local_unbounded():
            return max(bounded_limit, FIRST_PARTY_SOURCEMAP_BYTES)
        return bounded_limit

    def paced(self, url: str) -> bool:
        """Whether a request to ``url`` waits for the configured request spacing."""
        return not self.unbounded(url)

    def record_bypass(self, kind: BypassKind, url: str, amount: int = 1) -> None:
        """Count one effect of the policy for the summary note.

        A request that skipped the spacing counts only when spacing is configured
        (``crawler.rate_limit > 0``): with no spacing nothing was bypassed.
        """
        if kind == "unpaced" and not self._crawler.rate_limit > 0:
            return
        self.ledger.record(kind, url, amount)

    def record_body_size(self, url: str, size: int) -> None:
        """Count an unbounded body that is larger than the bounded limit."""
        if size > self.default_max_bytes and self.unbounded(url):
            self.record_bypass("size", url, size)

    def redirect_chain(self, max_redirects: int) -> RedirectChain:
        """A redirect chain whose hops between unbounded URLs do not count toward ``max_redirects``."""
        if not self.enabled:
            return RedirectChain(max_redirects)
        return RedirectChain(
            max_redirects,
            hop_counts=self.hop_counts,
            on_uncounted_hop=self._record_uncounted_hop,
        )

    def _record_uncounted_hop(self, url: str) -> None:
        self.record_bypass("redirect_hop", url, 1)

    def pacing_gate(
        self, acquire: Callable[[str], Any] | None,
    ) -> Callable[[str], Any] | None:
        """``acquire`` (a limiter's spacing wait) applied only to paced URLs."""
        if acquire is None:
            return None

        async def gate(url: str) -> None:
            if self.paced(url):
                result = acquire(url)
                if inspect.isawaitable(result):
                    await result
            else:
                self.record_bypass("unpaced", url, 1)

        return gate
