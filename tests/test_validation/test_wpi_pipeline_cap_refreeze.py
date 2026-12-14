"""WP-I I-05: the operational profile's correlation-cap expectations after CMP-02.

WP-H stopped projecting the implied same-file clique cap into completeness, and I-04 made the
correlation-quality marker follow that projection. The frozen operational profile still expected a
same-file ``correlation_graph_truncated`` issue on both lanes and accepted no lane without one. It now
expects what the pipeline reports: no cap issue on the local lane (with a complete,
truncation-free marker) and only the runtime pass cap on the remote lane.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from bundleInspector.core.correlation_quality import mark_correlation_quality
from bundleInspector.core.report_finalizer import correlation_graph_completeness_issue
from bundleInspector.correlator.graph import Correlator
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)
from bundleInspector.validation import pipeline_metrics as pipeline_module
from bundleInspector.validation.pipeline_metrics import (
    EXPECTED_REMOTE_RUNTIME_CAP_PASSES,
    EXPECTED_REMOTE_RUNTIME_CAP_UNKNOWN,
    SHARD_COUNT,
)


def _marker_config(state: str, exact: int, unknown: int) -> dict[str, Any]:
    return {
        "correlation_quality": {
            "revision": "correlation-quality-v1",
            "state": state,
            "reason_code": (
                "correlation_graph_truncated" if state == "truncated" else "correlation_analysis_complete"
            ),
            "candidate_attempts": 9,
            "emitted": 7,
            "duplicate_dropped": 2,
            "truncated_candidates": exact,
            "truncated_candidates_lower_bound": exact + unknown,
            "truncated_candidates_unknown": unknown,
        }
    }


def test_no_lane_expects_the_implied_same_file_cap() -> None:
    for shard_index in range(SHARD_COUNT):
        assert pipeline_module._expected_cap_issue(shard_index, remote=False) is None
        remote = pipeline_module._expected_cap_issue(shard_index, remote=True)
        assert remote is not None
        unknown = EXPECTED_REMOTE_RUNTIME_CAP_UNKNOWN[shard_index]
        assert remote["affected_count"] == unknown
        assert remote["details"] == {
            "capped_passes": {"_add_runtime_edges": EXPECTED_REMOTE_RUNTIME_CAP_PASSES[shard_index]},
            "truncated_candidates": 0,
            "truncated_candidates_lower_bound": unknown,
            "truncated_candidates_unknown": unknown,
        }


def test_a_lane_without_a_cap_issue_requires_a_complete_marker() -> None:
    complete = Report(config=_marker_config("complete", 0, 0))
    failures = pipeline_module._Failures()

    digest = pipeline_module._verify_correlation_cap_contract(
        complete, [], failures, lane="local",
    )

    assert digest is not None and failures.count == 0
    # Deterministic: the same projection always binds to the same digest.
    assert digest == pipeline_module._verify_correlation_cap_contract(
        Report(config=_marker_config("complete", 0, 0)), [], pipeline_module._Failures(),
        lane="local",
    )


@pytest.mark.parametrize(
    "config,message",
    [
        (_marker_config("truncated", 0, 3), "reports truncation without a cap issue"),
        ({}, "correlation quality projection is missing"),
    ],
    ids=["truncated-marker", "missing-marker"],
)
def test_a_lane_without_a_cap_issue_rejects_a_truncated_or_missing_marker(
    config: dict[str, Any], message: str,
) -> None:
    failures = pipeline_module._Failures()

    assert pipeline_module._verify_correlation_cap_contract(
        Report(config=config), [], failures, lane="local",
    ) is None
    assert failures.count == 1
    assert message in failures.items[0]


def _finding(finding_id: str, file_url: str, *, endpoint: bool = False) -> Finding:
    return Finding(
        id=finding_id,
        rule_id=f"rule-{finding_id}",
        category=Category.ENDPOINT if endpoint else Category.FLAG,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title=finding_id,
        evidence=Evidence(file_url=file_url, file_hash=f"hash:{file_url}", line=10, column=0),
        extracted_value=f"https://api.example.com/v1/{finding_id}" if endpoint else "same",
        value_type="api_endpoint" if endpoint else "test",
    )


@pytest.mark.parametrize("mixed", [False, True], ids=["same-file-only", "same-file-and-config"])
def test_real_graph_projection_satisfies_the_lane_contract(mixed: bool) -> None:
    findings = [_finding(f"f{index:02d}", "file:///big.js") for index in range(12)]
    if mixed:
        findings += [_finding(f"ep{index}", f"file:///ep{index}.js", endpoint=True) for index in range(9)]
    graph = Correlator().correlate(findings)
    assert "_add_same_file_edges" in graph.telemetry["capped_passes"]
    issue = correlation_graph_completeness_issue(graph)
    report = Report()
    mark_correlation_quality(report, graph)
    failures = pipeline_module._Failures()

    digest = pipeline_module._verify_correlation_cap_contract(
        report, [issue.model_dump(mode="json")] if issue is not None else [], failures, lane="graph",
    )

    assert (issue is not None) is mixed
    assert digest is not None and failures.count == 0


@pytest.mark.parametrize(
    "status,issues,expected_failure",
    [("complete", [], False), ("partial", [], True)],
)
def test_a_shard_lane_without_expected_issues_expects_complete_status(
    monkeypatch: pytest.MonkeyPatch, status: str, issues: list[Any], expected_failure: bool,
) -> None:
    for field in (
        "EXPECTED_SHARD_FINDINGS", "EXPECTED_SHARD_ADJUDICATED", "EXPECTED_SHARD_UNADJUDICATED",
    ):
        monkeypatch.setattr(pipeline_module, field, (0, 0, 0, 0))
    monkeypatch.setattr(
        pipeline_module, "_expected_analysis_issues", lambda shard, remote=False: [],
    )

    async def persisted(report: Report, config: Any, failures: Any, *, lane: str) -> Report:
        return report

    monkeypatch.setattr(pipeline_module, "_persisted_report", persisted)
    report = Report(
        config=_marker_config("complete", 0, 0),
        completeness={"status": status, "issues": issues},
    )
    failures = pipeline_module._Failures()

    asyncio.run(pipeline_module._verify_report(
        report, pipeline_module.Config(),
        pipeline_module.PipelineShard(index=0, cases=(), source_bytes=0),
        {}, failures, lane="local",
    ))

    mismatch = [item for item in failures.items if "completeness differs" in item]
    assert bool(mismatch) is expected_failure
    if not expected_failure:
        assert failures.count == 0
