"""F01 §9: the reports of a multi-target scan's per-target sub-jobs merge into one report.

Each target runs as its own unchanged single-target sub-job (design B, F01 §5.2); these tests pin
how their reports become the one report the scan returns.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timezone
from typing import Any

import pytest

from bundleInspector.core.correlation_quality import (
    correlation_quality_marker,
    mark_correlation_quality,
)
from bundleInspector.core.report_finalizer import (
    MULTI_TARGET_TARGET_BLOCKED_CODE,
    MULTI_TARGET_TARGET_FAILED_CODE,
    REPORT_PERSISTENCE_FAILED_CODE,
    finalize_report,
    is_canonical_report,
)
from bundleInspector.core.report_merge import (
    MAX_TARGET_CONTEXTS,
    SubJobOutcome,
    merge_reports,
    report_target_status,
    target_final_urls,
)
from bundleInspector.core.runtime_observation import (
    mark_runtime_observation,
    runtime_observation_marker,
)
from bundleInspector.core.targets import TargetPlan, build_targets, target_rollups
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.storage.models import (
    AssetProvenance,
    Category,
    Cluster,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Correlation,
    EdgeType,
    Evidence,
    Finding,
    JSAsset,
    Report,
    RiskTier,
    Severity,
)

_T0 = datetime(2026, 12, 10, 9, 0, 0, tzinfo=timezone.utc)
_SHARED_JS = "https://cdn.example/shared.js"
_SHARED_HASH = "a" * 64


def _asset(url: str, content_hash: str, page: str, *, first_party: bool, asset_id: str) -> JSAsset:
    return JSAsset(
        id=asset_id,
        url=url,
        content_hash=content_hash,
        load_context=page,
        initiator=page,
        is_first_party=first_party,
        provenance=[AssetProvenance(url=url, initiator=page, load_context=page)],
        fetch_time=_T0,
    )


def _finding(
    finding_id: str,
    file_url: str,
    file_hash: str,
    *,
    value: str = "AKIAEXAMPLEKEY000001",
    severity: Severity = Severity.HIGH,
    tier: RiskTier = RiskTier.P1,
    metadata: dict[str, Any] | None = None,
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="aws-access-key",
        category=Category.SECRET,
        severity=severity,
        confidence=Confidence.HIGH,
        title="AWS access key",
        extracted_value=value,
        value_type="aws_access_key",
        risk_tier=tier,
        evidence=Evidence(file_url=file_url, file_hash=file_hash, line=3, column=7),
        created_at=_T0,
        metadata=dict(metadata or {}),
    )


def _sub_report(
    job_id: str,
    page: str,
    *,
    first_party_shared: bool,
    shared_severity: Severity = Severity.HIGH,
    issues: list[CompletenessIssue] | None = None,
) -> Report:
    own_url = f"{page}app.js"
    own_hash = job_id[-1] * 64
    report = Report(
        id=f"report-{job_id}",
        job_id=job_id,
        created_at=_T0,
        completed_at=_T0,
        seed_urls=[page],
        assets=[
            _asset(own_url, own_hash, page, first_party=True, asset_id=f"asset-{job_id}-own"),
            _asset(
                _SHARED_JS, _SHARED_HASH, page,
                first_party=first_party_shared, asset_id=f"asset-{job_id}-shared",
            ),
        ],
        findings=[
            _finding(f"{job_id}-own", own_url, own_hash, value=f"AKIA{job_id.upper()[-1] * 16}"),
            _finding(
                f"{job_id}-shared", _SHARED_JS, _SHARED_HASH, severity=shared_severity,
                metadata={
                    "is_first_party": first_party_shared,
                    "url_resolution": {
                        "template": "/api/x",
                        "resolution": "page_relative",
                        "absolute": [{
                            "url": "https://cdn.example/api/x",
                            "page_url": "https://cdn.example/",
                            "basis": "page_url",
                            "confidence": "high",
                            "target_ids": [],
                        }],
                        "absolute_total": 1,
                    },
                },
            ),
        ],
        correlations=[Correlation(
            id="c1", edge_type=EdgeType.SAME_FILE,
            source_finding_id=f"{job_id}-own", target_finding_id=f"{job_id}-shared",
            confidence=Confidence.MEDIUM, reasoning="same page", created_at=_T0,
        )],
        clusters=[Cluster(id="k1", name="keys", finding_ids=[f"{job_id}-own", f"{job_id}-shared"])],
    )
    report.findings[0].correlation_ids = ["c1"]
    report.findings[0].cluster_id = "k1"
    report.findings[1].correlation_ids = ["c1"]
    report.findings[1].cluster_id = "k1"
    report.completeness.issues = list(issues or [])
    if report.completeness.issues:
        report.completeness.status = CompletenessStatus.PARTIAL
    mark_runtime_observation(
        report, state="collected", observed_request_count=2,
        reason_code="collector_evidence_complete",
    )
    mark_correlation_quality(report, CorrelationGraph())
    finalize_report(report)
    report.compute_summary()
    return report


def _plan() -> TargetPlan:
    return build_targets(["https://one.example/", "https://two.example/", "not a url"])


def _outcomes(plan: TargetPlan, **reports: Report) -> dict[str, SubJobOutcome]:
    one, two = plan.runnable
    return {
        one.id: SubJobOutcome(
            status=report_target_status(reports["one"]), report=reports["one"],
            sub_job_id=f"parent--{one.id}", started_at=_T0, completed_at=_T0,
        ),
        two.id: SubJobOutcome(
            status=report_target_status(reports["two"]), report=reports["two"],
            sub_job_id=f"parent--{two.id}", started_at=_T0, completed_at=_T0,
        ),
    }


def _merged(**options: Any) -> tuple[Report, TargetPlan]:
    plan = _plan()
    one = _sub_report("job1", "https://one.example/", first_party_shared=False)
    two = _sub_report(
        "job2", "https://two.example/", first_party_shared=True, shared_severity=Severity.CRITICAL,
        issues=[CompletenessIssue(code="parse_failed", stage="parse", message="x", affected_count=1)],
    )
    report = merge_reports(
        plan, _outcomes(plan, one=one, two=two), job_id="parent", config={"quiet": True},
        started_at=_T0, **options,
    )
    return report, plan


def _stable_dump(report: Report) -> str:
    data = report.model_dump(mode="json", exclude={"id", "completed_at", "duration_seconds"})
    data["config"].pop("report_finalization", None)
    return json.dumps(data, sort_keys=True)


def test_a_shared_asset_is_one_asset_attributed_to_every_target_that_loaded_it() -> None:
    report, plan = _merged()
    one, two, _blocked = plan.targets
    shared = [asset for asset in report.assets if asset.url == _SHARED_JS]
    assert len(shared) == 1
    assert shared[0].target_ids == sorted([one.id, two.id])
    # First-party only where that sub-job said so; the legacy flag is "first-party anywhere".
    assert shared[0].first_party_target_ids == [two.id]
    assert shared[0].is_first_party is True
    assert shared[0].id == "asset-job1-shared"
    assert [item.load_context for item in shared[0].provenance] == [
        "https://one.example/", "https://two.example/",
    ]
    own = {asset.url: asset.target_ids for asset in report.assets if asset.url != _SHARED_JS}
    assert own == {"https://one.example/app.js": [one.id], "https://two.example/app.js": [two.id]}


def test_the_same_content_at_two_urls_stays_two_assets() -> None:
    plan = build_targets(["https://one.example/", "https://two.example/"])
    reports = {}
    for name, page in (("one", "https://one.example/"), ("two", "https://two.example/")):
        reports[name] = Report(job_id=name, assets=[
            _asset(f"{page}bundle.js", _SHARED_HASH, page, first_party=True, asset_id=f"a-{name}")
        ])
        finalize_report(reports[name])
    report = merge_reports(plan, _outcomes(plan, **reports), job_id="parent", config={})
    assert sorted(asset.url for asset in report.assets) == [
        "https://one.example/bundle.js", "https://two.example/bundle.js",
    ]


def test_a_shared_finding_keeps_its_first_target_and_records_per_target_values() -> None:
    report, plan = _merged()
    one, two, _blocked = plan.targets
    shared = next(f for f in report.findings if f.evidence.file_url == _SHARED_JS)
    assert shared.target_ids == sorted([one.id, two.id])
    assert shared.id == "job1-shared"
    # The highest severity wins; each target's own value is kept beside it.
    assert shared.severity == Severity.CRITICAL
    assert [score["target_id"] for score in shared.metadata["target_scores"]] == [one.id, two.id]
    assert [score["severity"] for score in shared.metadata["target_scores"]] == ["high", "critical"]
    assert shared.metadata["target_contexts"] == [
        {"target_id": one.id, "load_context": "https://one.example/",
         "initiator": "https://one.example/", "is_first_party": False},
        {"target_id": two.id, "load_context": "https://two.example/",
         "initiator": "https://two.example/", "is_first_party": True},
    ]
    # The legacy single values stay the first target's.
    assert shared.metadata["is_first_party"] is False
    own = next(f for f in report.findings if f.id == "job1-own")
    assert own.target_ids == [one.id]
    assert "target_scores" not in own.metadata
    assert len(report.findings) == 3


def test_file_level_metadata_is_kept_once_across_targets() -> None:
    """A target's report names the finding that carries a file's tables by that report's ids."""
    tables = {"imports": ["./a"], "call_graph": {"global": ["load"]}}
    plan = _plan()
    one = _sub_report("job1", "https://one.example/", first_party_shared=True)
    two = _sub_report("job2", "https://two.example/", first_party_shared=True)
    # Only the second target reports more findings of the shared file; its carrier merges into the
    # first target's finding.
    one.findings[1].metadata.update(tables)
    two.findings[1].metadata.update(tables)
    two.findings += [
        _finding(f"job2-more{index}", _SHARED_JS, _SHARED_HASH, value=f"AKIAEXAMPLEKEY00001{index}",
                 metadata={"file_metadata_ref": "job2-shared", "own": index})
        for index in range(2)
    ]
    before = two.model_dump_json()
    report = merge_reports(
        plan, _outcomes(plan, one=one, two=two), job_id="parent", config={}, started_at=_T0,
    )
    assert two.model_dump_json() == before
    of_file = [f for f in report.findings if f.evidence.file_url == _SHARED_JS]
    assert len(of_file) == 3
    carrier = of_file[0]
    assert {key: carrier.metadata[key] for key in tables} == tables
    assert "file_metadata_ref" not in carrier.metadata
    for index, finding in enumerate(of_file[1:]):
        assert finding.metadata["file_metadata_ref"] == carrier.id and finding.metadata["own"] == index
        assert not tables.keys() & finding.metadata.keys()


def test_identical_absolute_url_items_union_their_targets() -> None:
    report, plan = _merged()
    one, two, _blocked = plan.targets
    shared = next(f for f in report.findings if f.evidence.file_url == _SHARED_JS)
    resolution = shared.metadata["url_resolution"]
    assert [item["target_ids"] for item in resolution["absolute"]] == [sorted([one.id, two.id])]
    assert resolution["absolute_total"] == 1


def test_a_request_method_keeps_two_findings_apart() -> None:
    plan = build_targets(["https://one.example/", "https://two.example/"])
    reports = {}
    for name, method in (("one", "GET"), ("two", "POST")):
        reports[name] = Report(job_id=name, findings=[
            _finding(f"f-{name}", _SHARED_JS, _SHARED_HASH, metadata={"method": method})
        ])
        finalize_report(reports[name])
    report = merge_reports(plan, _outcomes(plan, **reports), job_id="parent", config={})
    assert sorted(f.metadata["method"] for f in report.findings) == ["GET", "POST"]


def test_target_contexts_are_bounded() -> None:
    urls = [f"https://site{index}.example/" for index in range(MAX_TARGET_CONTEXTS + 2)]
    plan = build_targets(urls)
    outcomes = {}
    for spec in plan.targets:
        sub = Report(job_id=spec.id, findings=[_finding(f"f-{spec.id}", _SHARED_JS, _SHARED_HASH)])
        finalize_report(sub)
        outcomes[spec.id] = SubJobOutcome(status="complete", report=sub)
    report = merge_reports(plan, outcomes, job_id="parent", config={})
    (finding,) = report.findings
    assert len(finding.target_ids) == len(urls)
    assert len(finding.metadata["target_contexts"]) == MAX_TARGET_CONTEXTS
    assert finding.metadata["target_contexts_truncated"] is True


def test_correlations_and_clusters_are_renumbered_per_target() -> None:
    report, plan = _merged()
    one, two, _blocked = plan.targets
    assert [c.id for c in report.correlations] == [f"{one.id}:c1", f"{two.id}:c1"]
    second = report.correlations[1]
    # The shared finding of target two is the merged (first-seen) finding.
    assert (second.source_finding_id, second.target_finding_id) == ("job2-own", "job1-shared")
    assert [c.id for c in report.clusters] == [f"{one.id}:k1", f"{two.id}:k1"]
    assert report.clusters[1].finding_ids == ["job2-own", "job1-shared"]
    shared = next(f for f in report.findings if f.id == "job1-shared")
    assert shared.correlation_ids == [f"{one.id}:c1", f"{two.id}:c1"]
    assert shared.cluster_id == f"{one.id}:k1"
    assert shared.metadata["additional_cluster_ids"] == [f"{two.id}:k1"]


def test_completeness_names_each_target_and_discloses_blocked_and_failed_targets() -> None:
    plan = _plan()
    one, two, blocked = plan.targets
    sub = _sub_report(
        "job1", "https://one.example/", first_party_shared=False,
        issues=[
            CompletenessIssue(code="parse_failed", stage="parse", message="x", affected_count=1),
            CompletenessIssue(
                code=REPORT_PERSISTENCE_FAILED_CODE, stage="report", message="x", affected_count=1,
            ),
        ],
    )
    outcomes = {
        one.id: SubJobOutcome(status="partial", report=sub, sub_job_id=f"parent--{one.id}"),
        two.id: SubJobOutcome(
            status="failed", status_reason="sub_job_failed:RuntimeError",
            sub_job_id=f"parent--{two.id}",
        ),
    }
    report = merge_reports(plan, outcomes, job_id="parent", config={})
    issues = [(issue.code, issue.details.get("target_id")) for issue in report.completeness.issues]
    assert ("parse_failed", one.id) in issues
    assert (MULTI_TARGET_TARGET_BLOCKED_CODE, blocked.id) in issues
    assert (MULTI_TARGET_TARGET_FAILED_CODE, two.id) in issues
    # The sub-job's own storage outcome does not describe the merged report.
    assert REPORT_PERSISTENCE_FAILED_CODE not in {code for code, _ in issues}
    assert report.completeness.status == CompletenessStatus.PARTIAL
    assert [target.status for target in report.targets] == ["partial", "failed", "blocked"]
    assert report.targets[1].final_urls == []
    assert report.config["multi_target"] == {
        "mode": "origin", "concurrency": 1,
        "targets": [one.id, two.id, blocked.id],
        "sub_jobs": [f"parent--{one.id}", f"parent--{two.id}"],
    }
    rollups = target_rollups(report)
    assert rollups["targets"][two.id]["coverage_status"] == "partial"
    assert rollups["targets"][one.id]["coverage_status"] == "partial"


def test_a_complete_merge_is_complete_and_canonical() -> None:
    plan = build_targets(["https://one.example/", "https://two.example/"])
    reports = {
        name: _sub_report(f"job{index}", f"https://{name}.example/", first_party_shared=True)
        for index, name in enumerate(("one", "two"), start=1)
    }
    report = merge_reports(plan, _outcomes(plan, **reports), job_id="parent", config={})
    assert report.completeness.status == CompletenessStatus.COMPLETE
    assert report.completeness.issues == []
    assert is_canonical_report(report)
    assert report.summary.total_findings == len(report.findings) == 3
    sub_marker = runtime_observation_marker(reports["one"])
    assert sub_marker is not None
    assert runtime_observation_marker(report) == {
        **sub_marker, "observed_request_count": 4,
    }
    marker = correlation_quality_marker(report)
    assert marker is not None and marker["state"] == "complete"


def test_the_merge_does_not_depend_on_sub_job_completion_order() -> None:
    first, plan = _merged()
    one = _sub_report("job1", "https://one.example/", first_party_shared=False)
    two = _sub_report(
        "job2", "https://two.example/", first_party_shared=True, shared_severity=Severity.CRITICAL,
        issues=[CompletenessIssue(code="parse_failed", stage="parse", message="x", affected_count=1)],
    )
    outcomes = list(_outcomes(plan, one=one, two=two).items())
    for seed in range(3):
        random.Random(seed).shuffle(outcomes)
        again = merge_reports(
            plan, dict(outcomes), job_id="parent", config={"quiet": True}, started_at=_T0,
        )
        assert _stable_dump(again) == _stable_dump(first)


def test_finalizing_the_merged_report_again_changes_nothing() -> None:
    report, _plan_ = _merged()
    before = _stable_dump(report)
    finalize_report(report)
    report.compute_summary()
    assert _stable_dump(report) == before


def test_sub_job_reports_are_not_modified() -> None:
    plan = _plan()
    one = _sub_report("job1", "https://one.example/", first_party_shared=False)
    two = _sub_report("job2", "https://two.example/", first_party_shared=True)
    snapshots = [r.model_dump_json() for r in (one, two)]
    merge_reports(plan, _outcomes(plan, one=one, two=two), job_id="parent", config={})
    assert [r.model_dump_json() for r in (one, two)] == snapshots


def test_final_urls_are_document_urls_entries_first() -> None:
    plan = build_targets(["https://one.example/start"])
    spec = plan.targets[0]
    report = Report(assets=[
        _asset("https://one.example/a.js", "1" * 64, "https://one.example/home", first_party=True,
               asset_id="a"),
        _asset("https://one.example/b.js", "2" * 64, "https://one.example/start", first_party=True,
               asset_id="b"),
        # A dynamically imported chunk names its importing script, which is not a page.
        JSAsset(url="https://one.example/c.js", initiator="https://one.example/a.js"),
        JSAsset(url="inline:1", load_context="about:blank"),
    ])
    assert target_final_urls(spec, report) == [
        "https://one.example/start", "https://one.example/home",
    ]


def test_the_page_url_fallback_hook_receives_each_targets_final_urls() -> None:
    calls: list[tuple[str, dict[str, tuple[str, ...]]]] = []

    def hook(report: Report, final_urls: Any) -> None:
        calls.append((report.job_id, dict(final_urls)))

    _report, plan = _merged(page_url_fallback=hook)
    one, two, _blocked = plan.targets
    assert calls == [("parent", {
        one.id: ("https://one.example/",), two.id: ("https://two.example/",),
    })]


def test_an_outcome_is_required_for_every_runnable_target() -> None:
    plan = _plan()
    with pytest.raises(ValueError, match="no sub-job outcome"):
        merge_reports(plan, {}, job_id="parent", config={})
    one, two, _blocked = plan.targets
    with pytest.raises(ValueError, match="only a failed sub-job has no report"):
        merge_reports(plan, {
            one.id: SubJobOutcome(status="complete"),
            two.id: SubJobOutcome(status="failed"),
        }, job_id="parent", config={})


def test_an_unreachable_target_is_failed_and_keeps_its_own_crawl_issues() -> None:
    plan = _plan()
    one, two = plan.runnable
    unreachable = Report(
        id="report-job2", job_id="job2", created_at=_T0, completed_at=_T0,
        seed_urls=["https://two.example/"],
    )
    unreachable.completeness.issues = [CompletenessIssue(
        code="crawl_transient_failure", stage="crawl", message="connection refused",
        affected_count=1, details={"phase": "static", "status": 0},
    )]
    unreachable.completeness.status = CompletenessStatus.PARTIAL
    finalize_report(unreachable)
    unreachable.compute_summary()
    assert report_target_status(unreachable) == "failed"
    # Collected assets make a crawl problem partial coverage, not a failed target.
    reachable = _sub_report(
        "job1", "https://one.example/", first_party_shared=False,
        issues=[CompletenessIssue(code="crawl_transient_failure", stage="crawl", message="x")],
    )
    assert report_target_status(reachable) == "partial"

    outcomes = _outcomes(plan, one=_sub_report(
        "job1", "https://one.example/", first_party_shared=False,
    ), two=unreachable)
    outcomes[two.id] = SubJobOutcome(
        status="failed", report=unreachable, sub_job_id=f"parent--{two.id}",
        status_reason="collection_failed",
    )
    report = merge_reports(plan, outcomes, job_id="parent", config={})
    issues = [(issue.code, issue.details.get("target_id")) for issue in report.completeness.issues]
    assert (MULTI_TARGET_TARGET_FAILED_CODE, two.id) in issues
    assert ("crawl_transient_failure", two.id) in issues
    assert [target.status for target in report.targets][:2] == ["complete", "failed"]
    assert report.targets[1].status_reason == "collection_failed"
