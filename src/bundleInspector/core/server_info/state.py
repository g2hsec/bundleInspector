"""Everything a scan keeps to rebuild its server information."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, get_args

from bundleInspector.config import SERVER_PROBE_GROUPS, ServerInfoConfig
from bundleInspector.core.server_info.facts import MAX_SERVER_HOSTS, STATE_VERSION, FactStore

if TYPE_CHECKING:
    from bundleInspector.core.server_info.leads import Leads
    from bundleInspector.storage.models import ServerInfoReport

logger = logging.getLogger(__name__)
STATE_KEY = "server_info"
NOTE_CODE = "server_info_incomplete"
# In the order in which one of several is reported.
REASONS = (
    "probe_deadline", "probe_budget", "evidence_limit", "blocked_by_edge", "resolver_unavailable",
    "internal_error",
)
MAX_DOMAINS = 64
MAX_CANDIDATES = 32
MAX_REQUESTS = 4096
# Notes only the sender of a probe can write; every other note is derived from the facts.
PROBE_NOTES = frozenset({"client_penalised"})
_ROW_KEYS = {"requests", "outcome", "reason_code"}
# Groups that belong to the whole scan. Their row stands under this name instead of an origin.
SCAN_ROW = "*"
_STATE_KEYS = {
    "version", "facts", "responses", "tls", "attempted", "dropped", "probed", "incomplete",
    "leads", "probe_notes", "domains", "dropped_domains", "origin_candidates",
}

Row = dict[str, Any]


def probe_row(requests: int, outcome: str, reason: str | None = None) -> Row:
    return {"requests": requests, "outcome": outcome, "reason_code": reason}


def _invalid() -> ValueError:
    return ValueError("invalid server info state")


def _rows_from_state(value: object) -> dict[str, dict[str, Row]]:
    from bundleInspector.storage.models import ServerProbeOutcome

    if type(value) is not dict or len(value) > MAX_SERVER_HOSTS + 1:
        raise _invalid()
    found: dict[str, dict[str, Row]] = {}
    for origin, rows in value.items():
        if type(origin) is not str or len(origin) > 512 or type(rows) is not dict:
            raise _invalid()
        for group, row in rows.items():
            if group not in SERVER_PROBE_GROUPS or type(row) is not dict or set(row) != _ROW_KEYS:
                raise _invalid()
            if type(row["requests"]) is not int or not 0 <= row["requests"] <= MAX_REQUESTS:
                raise _invalid()
            if row["outcome"] not in get_args(ServerProbeOutcome) or row["reason_code"] not in (None, *REASONS):
                raise _invalid()
        found[origin] = {group: dict(row) for group, row in rows.items()}
    return found


def _by_origin(value: object) -> dict[str, Any]:
    if type(value) is not dict or len(value) > MAX_SERVER_HOSTS or any(
            type(origin) is not str or len(origin) > 512 for origin in value):
        raise _invalid()
    return value


class ServerInfoState:
    def __init__(self, config: ServerInfoConfig) -> None:
        self.config = config
        self.enabled = config.enabled
        self.probe_groups = list(config.probes)
        self.facts = FactStore()
        self.incomplete: set[str] = set()
        # What was sent, per origin and group, and what a repeated run need not send again.
        self.probed: dict[str, dict[str, Row]] = {}
        self.leads: dict[str, Leads] = {}
        self.probe_notes: dict[str, set[str]] = {}
        self.domains: list[dict[str, Any]] = []
        self.dropped_domains = 0  # names that were not looked up
        self.origin_candidates: list[dict[str, Any]] = []
        self._report_loss: dict[str, int] = {}
        self._report_partial = False

    def mark_incomplete(self, reason: str) -> None:
        if reason in REASONS:
            self.incomplete.add(reason)

    def reason(self) -> str | None:
        rows = {row["reason_code"] for group in self.probed.values() for row in group.values()}
        return next((reason for reason in REASONS if reason in self.incomplete or reason in rows), None)

    def lead(self, origin: str) -> Leads | None:
        """The leads of an origin that is kept."""
        from bundleInspector.core.server_info.leads import Leads

        if self.facts.host(origin) is None:
            return None
        found = self.leads.get(origin)
        if found is None:
            self.leads = {known: lead for known, lead in self.leads.items() if known in self.facts.hosts}
            found = self.leads[origin] = Leads()
        return found

    def to_state(self) -> dict[str, Any] | None:
        """The checkpoint form; never raises, because a checkpoint must always be written."""
        try:
            if not self.enabled or not (
                    self.facts.hosts or self.facts.attempted or self.incomplete or self.probed or self.domains):
                return None
            return {
                "version": STATE_VERSION, **self.facts.to_state(),
                "probed": {origin: dict(sorted(rows.items())) for origin, rows in sorted(self.probed.items())},
                "incomplete": sorted(self.incomplete),
                "leads": {origin: lead.to_state() for origin, lead in sorted(self.leads.items())
                          if origin in self.facts.hosts},
                "probe_notes": {origin: sorted(notes) for origin, notes in sorted(self.probe_notes.items())},
                "domains": self.domains, "dropped_domains": self.dropped_domains,
                "origin_candidates": self.origin_candidates,
            }
        except Exception as error:
            logger.warning("server info state was not stored: %s", type(error).__name__)
            self.mark_incomplete("internal_error")
            return None

    def restore(self, state: object) -> None:
        if state is None or not self.enabled:
            return
        store = FactStore()
        store.seeds = self.facts.seeds
        try:
            if type(state) is not dict or set(state) != _STATE_KEYS:
                raise _invalid()
            if type(state["version"]) is not int or state["version"] != STATE_VERSION:
                raise _invalid()
            reasons = state["incomplete"]
            if type(reasons) is not list or any(reason not in REASONS for reason in reasons):
                raise _invalid()
            store.restore(state)
            probed = _rows_from_state(state["probed"])
            leads = self._leads_from_state(state["leads"])
            notes = _by_origin(state["probe_notes"])
            if any(type(found) is not list or not PROBE_NOTES.issuperset(found) for found in notes.values()):
                raise _invalid()
            domains, candidates = self._names_from_state(state["domains"], state["origin_candidates"])
            dropped = state["dropped_domains"]
            if type(dropped) is not int or not 0 <= dropped <= MAX_REQUESTS:
                raise _invalid()
        except Exception:
            logger.warning("ignored an invalid server info checkpoint state")
            # Collection is not repeated, so what the state held is lost; the report says so.
            self.mark_incomplete("internal_error")
            return
        self.facts = store
        self.incomplete = set(reasons)
        self.probed, self.leads = probed, leads
        self.probe_notes = {origin: set(found) for origin, found in notes.items()}
        self.domains, self.dropped_domains, self.origin_candidates = domains, dropped, candidates

    @staticmethod
    def _leads_from_state(value: object) -> dict[str, Leads]:
        found = _by_origin(value)
        if not found:
            return {}
        from bundleInspector.core.server_info.leads import leads_from_state

        return {origin: leads_from_state(lead) for origin, lead in found.items()}

    @staticmethod
    def _names_from_state(domains: object, candidates: object) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        from bundleInspector.storage.models import OriginCandidate, ServerDomain

        if type(domains) is not list or len(domains) > MAX_DOMAINS:
            raise _invalid()
        if type(candidates) is not list or len(candidates) > MAX_CANDIDATES:
            raise _invalid()
        return (
            [ServerDomain.model_validate(item).model_dump(mode="json") for item in domains],
            [OriginCandidate.model_validate(item).model_dump(mode="json") for item in candidates],
        )

    def note_report(self, report: ServerInfoReport) -> None:
        """What this report could not keep, for the note of this report only."""
        dropped = report.dropped
        self._report_partial = report.state == "partial"
        self._report_loss = {
            "affected_hosts": sum(host.truncated for host in report.hosts) + dropped.hosts,
            "dropped": dropped.hosts + dropped.facts + dropped.evidence + dropped.domains,
        }

    def note_details(self) -> dict[str, Any] | None:
        reason = self.reason() or (None if not self._report_partial else "no_answer" if any(
            row["outcome"] == "failed" for rows in self.probed.values() for row in rows.values()) else "evidence_limit")
        if not self.enabled or reason is None:
            return None
        return {"reason": reason, **{name: count for name, count in self._report_loss.items() if count}}
