"""F01 §9.5: a multi-target merge stamps each sub-job issue with ``details.target_id``.

The finalizer's exact producer shapes accept that one extra key, keep the issues of different
targets apart (each names coverage lost on its own target), and still reject a malformed id.
"""

from __future__ import annotations

from typing import Any

from bundleInspector.core.report_finalizer import (
    MULTI_TARGET_ISSUE_CODES,
    MULTI_TARGET_TARGET_BLOCKED_CODE,
    MULTI_TARGET_TARGET_FAILED_CODE,
    TARGET_ID_DETAIL_KEY,
    normalize_collector_terminal_issues,
    normalize_report_completeness_issues,
)
from bundleInspector.storage.models import CompletenessIssue

_ONE = "t-111111111111"
_TWO = "t-222222222222"
_TERMINAL = "Crawl phase 'static' lost coverage because one or more requests were terminally rejected"
_CAP = "Crawl phase 'static' reached a deterministic collection cap"


def _terminal(target: str | None, status: int) -> CompletenessIssue:
    details: dict[str, Any] = {"phase": "static", "failure_count": 1, "status_codes": [status]}
    if target is not None:
        details[TARGET_ID_DETAIL_KEY] = target
    return CompletenessIssue(
        code="crawl_terminal_failure", stage="crawl", message=_TERMINAL,
        affected_count=1, details=details,
    )


def _cap(target: str | None, dropped: int) -> CompletenessIssue:
    details: dict[str, Any] = {
        "phase": "static", "event_count": 1, "discovered": 10, "retained": 10 - dropped,
        "dropped": dropped, "resumable_frontier": False, "recovery_class": "permanent_loss",
    }
    if target is not None:
        details[TARGET_ID_DETAIL_KEY] = target
    return CompletenessIssue(
        code="crawl_page_cap", stage="crawl", message=_CAP, affected_count=dropped, details=details,
    )


def test_terminal_issues_merge_per_target() -> None:
    issues = normalize_collector_terminal_issues([
        _terminal(_ONE, 403), _terminal(_TWO, 404), _terminal(_ONE, 401),
    ])
    assert [(i.details[TARGET_ID_DETAIL_KEY], i.affected_count, i.details["status_codes"])
            for i in issues] == [(_ONE, 2, [401, 403]), (_TWO, 1, [404])]


def test_an_unstamped_terminal_issue_keeps_its_shape() -> None:
    (issue,) = normalize_collector_terminal_issues([_terminal(None, 403), _terminal(None, 404)])
    assert issue.details == {"phase": "static", "failure_count": 2, "status_codes": [403, 404]}


def test_a_malformed_target_id_is_not_an_exact_producer_shape() -> None:
    malformed = _terminal("target-1", 403)
    (issue,) = normalize_collector_terminal_issues([malformed])
    # Passed through untouched instead of being projected as a trusted producer issue.
    assert issue == malformed


def test_cap_issues_merge_per_target() -> None:
    issues = normalize_report_completeness_issues([_cap(_ONE, 2), _cap(_TWO, 3), _cap(_ONE, 1)])
    assert [(i.details[TARGET_ID_DETAIL_KEY], i.affected_count) for i in issues] == [
        (_ONE, 3), (_TWO, 3),
    ]


def test_the_multi_target_codes_are_one_closed_set() -> None:
    assert MULTI_TARGET_ISSUE_CODES == {
        MULTI_TARGET_TARGET_FAILED_CODE, MULTI_TARGET_TARGET_BLOCKED_CODE,
    }
