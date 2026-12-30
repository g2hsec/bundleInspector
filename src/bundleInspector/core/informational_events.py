"""Analysis events that inform without describing incomplete analysis (R3-06, FIX-R3A2).

The rule engine records what the user's ``rules.min_confidence`` removed as one per-file
``analysis_incomplete`` event. It travels the channel every analysis event takes to every report
(a JSON completeness issue, the CLI ``Threshold`` row, the dashboard banner), but the removal is a
filter the user asked for, not analysis that did not complete. Every status and verdict computation
(report status, ``AnalysisCompleteness.is_complete``, the public and privileged MCP completeness,
per-asset and virtual-source analysis statuses) therefore leaves such events, and the issues promoted
from them, out. Every other event and issue keeps its effect (``checkpoint_persistence_failed``, an
analysis note, still makes a report partial).

The module has no internal dependencies, so ``storage.models`` can use it.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any, Final, TypeVar

CONFIDENCE_THRESHOLD_COMPONENT: Final = "rule_engine"
CONFIDENCE_THRESHOLD_REASON: Final = "confidence_threshold_filtered"
# (component, reason) of the informational analysis events.
INFORMATIONAL_EVENTS: Final[frozenset[tuple[str, str]]] = frozenset(
    {(CONFIDENCE_THRESHOLD_COMPONENT, CONFIDENCE_THRESHOLD_REASON)}
)
# The completeness issue code the analysis producers promote a rule-engine event to.
INFORMATIONAL_ISSUE_CODES: Final[frozenset[str]] = frozenset({"rule_analysis_incomplete"})

_T = TypeVar("_T")


def _field(item: object, name: str) -> Any:
    if isinstance(item, Mapping):
        return item.get(name)
    return getattr(item, name, None)


def is_informational_event(event: object) -> bool:
    """Whether an ``analysis_incomplete`` event only informs (it describes no incomplete analysis)."""
    return isinstance(event, Mapping) and (
        event.get("component"),
        event.get("reason"),
    ) in INFORMATIONAL_EVENTS


def is_informational_issue(issue: object) -> bool:
    """Whether a completeness issue (a model or its JSON mapping) is a promoted informational event."""
    if _field(issue, "code") in {
        "ast_persistence_skipped_large", "first_party_limits_bypassed", "server_info_incomplete",
    }:
        return True
    return _field(issue, "code") in INFORMATIONAL_ISSUE_CODES and is_informational_event(
        _field(issue, "details")
    )


def status_events(events: Iterable[_T]) -> list[_T]:
    """The events a status or verdict computation counts."""
    return [event for event in events if not is_informational_event(event)]


def status_issues(issues: Iterable[_T]) -> list[_T]:
    """The completeness issues a status or verdict computation counts."""
    return [issue for issue in issues if not is_informational_issue(issue)]
