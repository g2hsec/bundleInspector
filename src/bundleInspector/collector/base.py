"""
Base collector classes and interfaces.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from types import TracebackType
from typing import TYPE_CHECKING, Any, Literal, TypedDict

from bundleInspector.storage.models import JSReference

if TYPE_CHECKING:
    from bundleInspector.collector.scope import ScopePolicy


DiscoveryAuthority = Literal["observed", "derived", "speculative"]
_DISCOVERY_AUTHORITIES = frozenset({"observed", "derived", "speculative"})


class _CollectorFailureAuthority(TypedDict, total=False):
    """Additive provenance for deciding whether a failed request reduced coverage."""

    authority: DiscoveryAuthority


class CollectorTerminalFailure(_CollectorFailureAuthority):
    """One terminal request loss that reduced collector coverage."""

    url: str
    reason: str
    status: int | None
    code: str
    phase: str


class _CollectorCapEventRequired(TypedDict):
    """One deterministic collector boundary that omitted discovered work."""

    code: str
    url: str
    discovered: int
    retained: int
    dropped: int
    resumable: bool
    phase: str


class CollectorCapEvent(_CollectorCapEventRequired, total=False):
    """Cap telemetry with an optional stable unit for otherwise identical boundaries."""

    unit: str


class BaseCollector(ABC):
    """Abstract base class for JS collectors."""

    name: str = "base"

    @abstractmethod
    def collect(
        self,
        url: str,
        scope: ScopePolicy,
    ) -> AsyncIterator[JSReference]:
        """
        Collect JS references from a URL.

        Args:
            url: The URL to collect from
            scope: Scope policy for filtering

        Yields:
            JSReference objects for discovered JS files
        """
        raise NotImplementedError

    async def setup(self) -> None:
        """Setup collector resources. Override if needed."""
        return None

    async def teardown(self) -> None:
        """Cleanup collector resources. Override if needed."""
        return None

    async def __aenter__(self) -> BaseCollector:
        await self.setup()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.teardown()

    # ------------------------------------------------------------ transient-failure accounting
    # DQ-C06: collectors historically SWALLOWED transient fetch/navigation failures (429/5xx/
    # timeout/nav-fail) by returning from collect(), and the orchestrator then checkpointed the
    # phase as complete -- freezing lost coverage as a finished 0-result with no retry and no
    # report telemetry. Collectors now record such failures here; the orchestrator reads them to
    # avoid a false-complete checkpoint and to surface the lost coverage.

    @property
    def retryable_failures(self) -> list[dict[str, Any]]:
        """Transient (retryable) failures swallowed during collect(). Lazily initialized so
        subclasses need not call super().__init__()."""
        fails = getattr(self, "_retryable_failures", None)
        if fails is None:
            fails = []
            self._retryable_failures = fails
        return fails

    def _record_retryable_failure(
        self,
        url: str,
        reason: str,
        status: int | None = None,
        *,
        authority: DiscoveryAuthority = "observed",
    ) -> None:
        """Record a swallowed transient failure so the phase is not frozen as complete."""
        if authority not in _DISCOVERY_AUTHORITIES:
            raise ValueError("invalid discovery authority")
        record = {
            "url": url,
            "reason": reason[:160],
            "status": status,
            "phase": getattr(self, "name", ""),
        }
        if authority != "observed":
            record["authority"] = authority
        if record not in self.retryable_failures:
            self.retryable_failures.append(record)

    @property
    def terminal_failures(self) -> list[CollectorTerminalFailure]:
        """Terminal request losses that must be reported but must not be retried."""
        failures = getattr(self, "_terminal_failures", None)
        if failures is None:
            failures = []
            self._terminal_failures = failures
        return failures

    def _record_terminal_failure(
        self,
        url: str,
        reason: str,
        code: str,
        status: int | None = None,
        *,
        authority: DiscoveryAuthority = "observed",
    ) -> None:
        """Record terminal coverage loss with a stable machine-readable reason."""
        if authority not in _DISCOVERY_AUTHORITIES:
            raise ValueError("invalid discovery authority")
        record: CollectorTerminalFailure = {
            "url": url,
            "reason": reason[:160],
            "status": status,
            "code": code,
            "phase": getattr(self, "name", ""),
        }
        if authority != "observed":
            record["authority"] = authority
        if record not in self.terminal_failures:
            self.terminal_failures.append(record)

    @property
    def cap_events(self) -> list[CollectorCapEvent]:
        """Deterministic work caps reached during collection."""
        events = getattr(self, "_cap_events", None)
        if events is None:
            events = []
            self._cap_events = events
        return events

    def _record_cap_event(
        self,
        *,
        code: str,
        url: str,
        discovered: int,
        retained: int,
        dropped: int,
        resumable: bool,
        unit: str = "",
    ) -> None:
        """Record a cap only when it omitted at least one discovered work item."""
        discovered_count = max(0, int(discovered))
        retained_count = max(0, min(int(retained), discovered_count))
        dropped_count = max(0, int(dropped))
        if dropped_count == 0:
            return
        event: CollectorCapEvent = {
            "code": code,
            "url": url,
            "discovered": discovered_count,
            "retained": retained_count,
            "dropped": dropped_count,
            "resumable": bool(resumable),
            "phase": getattr(self, "name", ""),
        }
        if unit:
            # Keep the complete private unit identity. The orchestrator applies its hard input
            # bound before length-framed hashing and never persists or projects this raw value.
            event["unit"] = unit
        if event not in self.cap_events:
            self.cap_events.append(event)

    @staticmethod
    def _is_transient_http_status(status: int) -> bool:
        """429 and 5xx are retryable; other 4xx are terminal (page genuinely absent/forbidden)."""
        return status == 429 or status >= 500

    @staticmethod
    def _is_redirect_http_status(status: int) -> bool:
        """3xx responses do not contain the requested evidence body for a fresh collector."""
        return 300 <= status < 400
