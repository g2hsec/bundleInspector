"""One target per origin, and every result attributed to the targets that reached it.

`ScanTarget` and the whole `TargetRollups` consumer existed before a producer did, so
`report.targets` was always empty and a multi-site scan returned one undifferentiated pile. These
tests pin the producer: how inputs become targets, how a target's outcome is recorded, and how
attribution follows the targets whose sub-jobs reached each result.

F01 §5.2 (design B, handoff §3.1 decision 1): targets are produced by `build_targets` and each
runs as its own sub-job; attribution is the merge of the sub-jobs' reports (`merge_reports`), not
an in-run derivation from provenance. The tests below were re-pointed from the removed in-run
producer (`build_scan_targets` / `attribute_report`) to that producer.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from bundleInspector.core.report_finalizer import finalize_report
from bundleInspector.core.report_merge import SubJobOutcome, merge_reports
from bundleInspector.core.targets import (
    UNATTRIBUTED,
    TargetPlan,
    TargetRollups,
    TargetStatus,
    build_targets,
)
from bundleInspector.storage.models import (
    AssetProvenance,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Report,
    Severity,
)

_T0 = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)


def _asset(url: str, page: str, *, first_party: bool) -> JSAsset:
    return JSAsset(
        id="asset-" + f"{abs(hash((url, page))) % 16**32:032x}",
        url=url,
        content_hash="h" * 64,
        load_context=page,
        is_first_party=first_party,
        provenance=[AssetProvenance(url=url, load_context=page)],
    )


def _finding(finding_id: str, file_url: str) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="r",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="t",
        description="d",
        extracted_value="v",
        evidence=Evidence(file_url=file_url, file_hash="h" * 64, line=1, column=0),
    )


def test_a_target_is_an_origin_not_a_seed_url() -> None:
    # A credential is scoped to an origin, so the origin is the unit a session authenticates and
    # therefore the unit a result is attributed to.
    targets = build_targets(
        ["https://app.example/", "https://app.example/admin", "https://portal.other/"]
    ).targets
    assert [target.label for target in targets] == ["app.example", "portal.other"]
    assert targets[0].entry_urls == ["https://app.example/", "https://app.example/admin"]
    # F01 §7.4 / D6: the key names its kind, so an origin key never collides with a label key.
    assert targets[0].origin == "https://app.example"
    assert targets[0].key == "origin:https://app.example"


def test_target_ids_are_deterministic_and_match_the_pinned_shape() -> None:
    # A resumed run must name the same target as the run it resumes.
    seeds = ["https://app.example/", "https://portal.other/"]
    first = [target.id for target in build_targets(seeds).targets]
    assert first == [target.id for target in build_targets(seeds).targets]
    assert first[0] != first[1]
    for target_id in first:
        assert len(target_id) == 14 and target_id.startswith("t-")
        int(target_id[2:], 16)


def test_an_unparseable_seed_contributes_no_half_identified_target() -> None:
    # F01 §7.4: an unparseable input is a target of its own, `blocked`, and never runs.
    plan = build_targets(["not a url", "https://app.example/"])
    assert [target.label for target in plan.runnable] == ["app.example"]
    (blocked,) = plan.blocked
    assert blocked.blocked_reason == "url_invalid" and blocked.origin == ""


def _plan_and_reports() -> tuple[TargetPlan, dict[str, Report]]:
    plan = build_targets(["https://app.example/", "https://portal.other/"])
    a, b = plan.targets
    reports = {
        a.id: Report(
            job_id=f"parent--{a.id}",
            assets=[
                _asset("https://app.example/main.js", "https://app.example/", first_party=True),
                _asset("https://cdn.example/lib.js", "https://app.example/", first_party=False),
                _asset("https://cdn.example/shared.js", "https://app.example/", first_party=False),
            ],
            findings=[
                _finding("f0", "https://app.example/main.js"),
                _finding("f1", "https://cdn.example/lib.js"),
                _finding("f2", "https://cdn.example/shared.js"),
            ],
        ),
        b.id: Report(
            job_id=f"parent--{b.id}",
            assets=[
                _asset("https://cdn.example/shared.js", "https://portal.other/", first_party=False),
                _asset("https://portal.other/app.js", "https://portal.other/", first_party=True),
            ],
            findings=[
                _finding("f2b", "https://cdn.example/shared.js"),
                _finding("f3", "https://portal.other/app.js"),
            ],
        ),
    }
    for report in reports.values():
        finalize_report(report)
    return plan, reports


def _outcome(
    report: Report,
    status: TargetStatus = "complete",
    *,
    sub_job_id: str | None = None,
    started_at: datetime | None = None,
    completed_at: datetime | None = None,
    duration_seconds: float = 0.0,
) -> SubJobOutcome:
    return SubJobOutcome(
        status=status, report=report, sub_job_id=sub_job_id, started_at=started_at,
        completed_at=completed_at, duration_seconds=duration_seconds,
    )


@pytest.mark.parametrize("status", ["complete", "partial"])
def test_a_targets_status_is_its_sub_jobs_outcome(status: TargetStatus) -> None:
    # Design B: one target is one sub-job, so its status is that sub-job's outcome, not a
    # combination of per-seed statuses.
    plan, reports = _plan_and_reports()
    outcomes = {tid: _outcome(report, status) for tid, report in reports.items()}
    report = merge_reports(plan, outcomes, job_id="parent", config={})
    assert [target.status for target in report.targets] == [status, status]


def test_a_targets_duration_is_its_sub_jobs_wall_clock() -> None:
    plan, reports = _plan_and_reports()
    a, b = plan.targets
    outcomes = {
        a.id: _outcome(
            reports[a.id], started_at=_T0, completed_at=_T0 + timedelta(seconds=30),
            duration_seconds=30.0, sub_job_id=f"parent--{a.id}",
        ),
        b.id: _outcome(reports[b.id], sub_job_id=f"parent--{b.id}"),
    }
    report = merge_reports(plan, outcomes, job_id="parent", config={})
    target = report.targets[0]
    assert target.duration_seconds == 30.0
    assert (target.started_at, target.completed_at) == (_T0, _T0 + timedelta(seconds=30))
    # D6: a target names its own sub-job, never the parent job.
    assert target.sub_job_id == f"parent--{a.id}"


def test_a_target_with_no_recorded_outcome_claims_no_duration() -> None:
    # 0.0 would read as a measurement; the fields stay absent instead.
    plan, reports = _plan_and_reports()
    outcomes = {tid: _outcome(report) for tid, report in reports.items()}
    target = merge_reports(plan, outcomes, job_id="parent", config={}).targets[1]
    assert target.duration_seconds == 0.0
    assert target.started_at is None and target.completed_at is None


def _attributed_report() -> tuple[Report, str, str]:
    plan, reports = _plan_and_reports()
    outcomes = {tid: _outcome(report) for tid, report in reports.items()}
    report = merge_reports(plan, outcomes, job_id="parent", config={})
    return report, plan.targets[0].id, plan.targets[1].id


def test_attribution_follows_the_sub_jobs_that_loaded_each_asset() -> None:
    report, a, b = _attributed_report()
    assert [(asset.url, asset.target_ids, asset.first_party_target_ids) for asset in report.assets] == [
        ("https://app.example/main.js", [a], [a]),     # served by the target itself
        ("https://cdn.example/lib.js", [a], []),       # third-party CDN, pulled in by A
        ("https://cdn.example/shared.js", sorted([a, b]), []),  # one script both sites load
        ("https://portal.other/app.js", [b], [b]),
    ]


def test_a_finding_inherits_its_assets_targets() -> None:
    report, a, b = _attributed_report()
    assert [finding.target_ids for finding in report.findings] == [[a], [a], sorted([a, b]), [b]]


def test_attribution_is_a_no_op_without_targets() -> None:
    # A single-target or local analysis has no targets and must not acquire empty attribution
    # fields: only a merge attributes.
    assets = [_asset("https://app.example/main.js", "https://app.example/", first_party=True)]
    report = Report(assets=assets, findings=[_finding("f0", assets[0].url)])
    finalize_report(report)
    assert report.assets[0].target_ids == []
    assert report.findings[0].target_ids == []
    assert "targets" not in report.model_dump()


def test_the_rollups_consume_what_the_producer_writes() -> None:
    """The producer is the first thing to make this consumer reachable, so pin the handoff."""
    report, a, b = _attributed_report()
    report.findings.append(_finding("f-unattributed", "https://unknown.example/x.js"))
    rollups = TargetRollups(report)
    for asset in report.assets:
        rollups.asset(asset)
    for finding in report.findings:
        rollups.finding(finding)

    assert rollups.rows["target", a]["assets_total"] == 3
    assert rollups.rows["target", a]["assets_first_party"] == 1
    assert rollups.rows["target", a]["assets_third_party"] == 2
    assert rollups.rows["target", a]["findings_total"] == 3
    assert rollups.rows["target", b]["assets_total"] == 2
    assert rollups.rows["target", b]["findings_total"] == 2
    # What could not be attributed is reported as such rather than silently folded into a target.
    assert rollups.rows["target", UNATTRIBUTED]["findings_total"] == 1


def test_an_incomplete_target_marks_its_coverage_partial() -> None:
    plan, reports = _plan_and_reports()
    a, _b = plan.targets
    reports[a.id].completeness.issues = [
        CompletenessIssue(code="parse_failed", stage="parse", message="x", affected_count=1)
    ]
    reports[a.id].completeness.status = CompletenessStatus.PARTIAL
    outcomes = {
        tid: _outcome(report, "partial" if tid == a.id else "complete")
        for tid, report in reports.items()
    }
    report = merge_reports(plan, outcomes, job_id="parent", config={})
    rollups = TargetRollups(report)
    assert rollups.rows["target", a.id]["coverage_status"] == "partial"
