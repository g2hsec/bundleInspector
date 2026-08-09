from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.core.runtime_observation import (
    HTTP_REQUEST_EVIDENCE,
    mark_runtime_observation,
    normalize_evidence_facts,
    runtime_observation_marker,
)
from bundleInspector.storage.models import Report


def test_runtime_marker_is_bounded_and_contains_no_observed_request_data() -> None:
    report = Report(job_id="job")

    mark_runtime_observation(
        report,
        state="collected",
        observed_request_count=3,
        reason_code="collector_evidence_complete",
    )

    assert runtime_observation_marker(report) == {
        "revision": "runtime-observation-marker-v2",
        "state": "collected",
        "observed_request_count": 3,
        "reason_code": "collector_evidence_complete",
    }
    assert "url" not in repr(report.config["runtime_observation"]).lower()


def test_legacy_or_malformed_runtime_marker_is_not_trusted() -> None:
    report = Report(job_id="job", config={"runtime_observation": {"state": "collected"}})

    assert runtime_observation_marker(report) is None


def test_runtime_marker_rejects_non_ijson_counts_and_open_reason_values() -> None:
    report = Report(job_id="job")

    with pytest.raises(ValueError, match="I-JSON"):
        mark_runtime_observation(
            report,
            state="partial",
            observed_request_count=1 << 53,
            reason_code="collector_evidence_incomplete",
        )
    with pytest.raises(ValueError, match="reason_code"):
        mark_runtime_observation(
            report,
            state="partial",
            observed_request_count=0,
            reason_code="private/" + ("x" * 10_000),
        )


def test_runtime_marker_accepts_exact_ijson_maximum_and_rejects_boolean_count() -> None:
    report = Report(job_id="job")
    maximum = (1 << 53) - 1

    mark_runtime_observation(
        report,
        state="partial",
        observed_request_count=maximum,
        reason_code="collector_evidence_incomplete",
    )
    marker = runtime_observation_marker(report)
    assert marker is not None
    assert marker["observed_request_count"] == maximum

    with pytest.raises(ValueError, match="non-negative integer"):
        mark_runtime_observation(
            report,
            state="partial",
            observed_request_count=True,
            reason_code="collector_evidence_incomplete",
        )


@pytest.mark.parametrize(
    "marker",
    [
        {
            "revision": "runtime-observation-marker-v2",
            "state": "partial",
            "observed_request_count": 1 << 53,
            "reason_code": "collector_evidence_incomplete",
        },
        {
            "revision": "runtime-observation-marker-v2",
            "state": "partial",
            "observed_request_count": 0,
            "reason_code": "private-path-is-not-a-closed-reason",
        },
    ],
)
def test_runtime_marker_reader_rejects_values_outside_canonical_contract(marker) -> None:
    report = Report(job_id="job", config={"runtime_observation": marker})

    assert runtime_observation_marker(report) is None


@pytest.mark.parametrize(
    ("state", "count", "reason"),
    [
        ("bogus", 0, "collector_evidence_unavailable"),
        ("collected", 1.5, "collector_evidence_complete"),
        ("collected", 1, "collector_evidence_incomplete"),
        ("partial", 0, "collector_evidence_complete"),
        ("not_collected", 1, "collector_evidence_unavailable"),
    ],
)
def test_failed_runtime_marker_write_is_atomic(state, count, reason) -> None:
    original = {"sentinel": {"kept": True}}
    report = Report(job_id="job", config=original)

    with pytest.raises(ValueError):
        mark_runtime_observation(
            report,
            state=state,
            observed_request_count=count,
            reason_code=reason,
        )

    assert report.config == original


class _CountingFacts(list[Any]):
    def __init__(self, values: list[Any]) -> None:
        super().__init__(values)
        self.iterated = 0

    def __iter__(self):
        for value in super().__iter__():
            self.iterated += 1
            yield value


def test_evidence_fact_normalization_rejects_excess_duplicates_with_bounded_work() -> None:
    facts = _CountingFacts(["response_success"] * 100)

    assert normalize_evidence_facts(facts, allowed=HTTP_REQUEST_EVIDENCE) is None
    assert facts.iterated <= len(HTTP_REQUEST_EVIDENCE) + 1
