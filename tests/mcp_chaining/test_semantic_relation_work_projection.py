"""Closed projection of semantic occurrence-classification work exhaustion."""

from __future__ import annotations

import json
from collections.abc import Mapping

import pytest

from bundleInspector.core.finding_semantics import (
    SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE,
    project_semantic_occurrence_incomplete_details,
)
from bundleInspector.mcp_server.contract import (
    AnalysisStage,
    AvailabilityState,
    CompletenessIssueView,
    CompletenessTelemetry,
    ReasonCode,
)
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    CompletenessIssue,
    CompletenessStatus,
    Report,
)

_KEY = b"s" * 32
_MAX_IJSON_INTEGER = (1 << 53) - 1
_CODE = "rule_analysis_incomplete"
_STAGE = "analyze"
_PRIVATE = "PRIVATE_SEMANTIC_CAP_CANARY"


def _exact_details(limit: object = 2_000_000) -> dict[str, object]:
    return {
        "component": "semantic_evidence",
        "phase": "occurrence_classification",
        "reason": "semantic_relation_work_cap",
        "partial_results": True,
        "limit": limit,
    }


def _report(
    *,
    code: str = _CODE,
    stage: str = _STAGE,
    details: Mapping[str, object] | None = None,
) -> Report:
    report = Report(
        id="semantic-cap-report",
        job_id="semantic-cap-job",
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[
                CompletenessIssue(
                    code=code,
                    stage=stage,
                    message=f"Private semantic diagnostic {_PRIVATE}",
                    affected_count=1,
                    details=dict(_exact_details() if details is None else details),
                )
            ],
        ),
    )
    report.compute_summary()
    return report


def _dashboard_island(report: Report, island_id: str) -> dict[str, object]:
    html = DashboardReporter().generate(report)
    prefix = f'<script id="{island_id}" type="application/json">'
    payload = html.split(prefix, 1)[1].split("</script>", 1)[0]
    return json.loads(payload)


@pytest.mark.parametrize("limit", [0, _MAX_IJSON_INTEGER])
def test_exact_semantic_cap_envelope_has_one_closed_projection(limit: int) -> None:
    assert project_semantic_occurrence_incomplete_details(
        _CODE,
        _STAGE,
        _exact_details(limit),
    ) == (
        SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE,
        {"partial_results": True, "limit": limit},
    )


@pytest.mark.parametrize(
    ("code", "stage", "details"),
    [
        (
            SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE,
            _STAGE,
            _exact_details(),
        ),
        ("analysis_issue", _STAGE, _exact_details()),
        (_CODE, "parse", _exact_details()),
        (_CODE, _STAGE, {**_exact_details(), "private": _PRIVATE}),
        (_CODE, _STAGE, {**_exact_details(), "component": "semantic-evidence"}),
        (_CODE, _STAGE, {**_exact_details(), "phase": "classification"}),
        (_CODE, _STAGE, {**_exact_details(), "reason": "relation_work_cap"}),
        (_CODE, _STAGE, {**_exact_details(), "partial_results": 1}),
        (_CODE, _STAGE, {**_exact_details(), "limit": True}),
        (_CODE, _STAGE, {**_exact_details(), "limit": -1}),
        (_CODE, _STAGE, {**_exact_details(), "limit": _MAX_IJSON_INTEGER + 1}),
        (_CODE, _STAGE, {**_exact_details(), "limit": 1.0}),
        (_CODE, _STAGE, {**_exact_details(), "limit": "1"}),
    ],
)
def test_malformed_semantic_cap_envelopes_never_gain_typed_authority(
    code: str,
    stage: str,
    details: Mapping[str, object],
) -> None:
    assert project_semantic_occurrence_incomplete_details(code, stage, details) is None


@pytest.mark.parametrize("limit", [0, _MAX_IJSON_INTEGER])
def test_public_and_analysis_v7_project_exact_semantic_cap_without_private_fields(
    limit: int,
) -> None:
    report = _report(details=_exact_details(limit))

    public_issue = PublicReportProjector(_KEY).project(report).completeness.issues[0]
    privileged_issue = PrivilegedAnalysisProjector(_KEY).completeness(report).issues[0]
    public_payload = public_issue.model_dump(mode="json")
    privileged_payload = privileged_issue.model_dump(mode="json")

    assert public_payload == {
        "code": SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE,
        "stage": "analyze",
        "message": (
            "Analysis coverage was reduced "
            f"({SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE})"
        ),
        "retryable": False,
        "affected_count": 1,
        "details": {"partial_results": True, "limit": limit},
    }
    assert privileged_payload["code"] == (SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE)
    assert privileged_payload["stage"] == "analyze"
    assert privileged_issue.telemetry is not None
    assert privileged_issue.telemetry.model_dump(
        mode="json",
        exclude_defaults=True,
        exclude_none=True,
    ) == {
        "partial_results": True,
        "limit": limit,
    }
    combined = json.dumps([public_payload, privileged_payload], sort_keys=True)
    for forbidden in (
        '"semantic_evidence"',
        '"occurrence_classification"',
        "semantic_relation_work_cap",
        _PRIVATE,
    ):
        assert forbidden not in combined


@pytest.mark.parametrize(
    ("code", "stage", "details"),
    [
        (
            SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE,
            _STAGE,
            _exact_details(),
        ),
        (_CODE, _STAGE, {**_exact_details(), "private": _PRIVATE}),
        (_CODE, _STAGE, {**_exact_details(), "limit": True}),
        (_CODE, "parse", _exact_details()),
        ("analysis_issue", _STAGE, _exact_details()),
    ],
)
def test_malformed_semantic_candidates_are_generic_and_private_free(
    code: str,
    stage: str,
    details: Mapping[str, object],
) -> None:
    report = _report(code=code, stage=stage, details=details)

    public_issue = PublicReportProjector(_KEY).project(report).completeness.issues[0]
    privileged_issue = PrivilegedAnalysisProjector(_KEY).completeness(report).issues[0]
    combined = json.dumps(
        [
            public_issue.model_dump(mode="json"),
            privileged_issue.model_dump(mode="json"),
        ],
        sort_keys=True,
    )

    assert public_issue.code != SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE
    assert public_issue.details == {}
    assert privileged_issue.code.value != SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE
    assert privileged_issue.telemetry is None
    for forbidden in (
        '"semantic_evidence"',
        '"occurrence_classification"',
        "semantic_relation_work_cap",
        _PRIVATE,
    ):
        assert forbidden not in combined


def test_unrelated_generic_rule_issue_keeps_existing_public_detail_projection() -> None:
    details = {
        "component": "another_rule",
        "reason": "another_cap",
        "partial_results": True,
        "limit": 7,
    }
    public_issue = (
        PublicReportProjector(_KEY).project(_report(details=details)).completeness.issues[0]
    )
    privileged_issue = (
        PrivilegedAnalysisProjector(_KEY).completeness(_report(details=details)).issues[0]
    )

    assert public_issue.code == _CODE
    assert public_issue.details == {"partial_results": True, "limit": 7}
    assert privileged_issue.code.value == _CODE
    assert privileged_issue.telemetry is None


def test_analysis_v7_contract_rejects_semantic_code_without_exact_telemetry() -> None:
    base = {
        "code": SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE,
        "stage": AnalysisStage.ANALYZE,
        "state": AvailabilityState.FAILED,
        "reason_code": ReasonCode.ANALYSIS_ISSUE,
        "affected_count": 1,
    }
    with pytest.raises(ValueError):
        CompletenessIssueView.model_validate(base)
    with pytest.raises(ValueError):
        CompletenessIssueView.model_validate(
            {
                **base,
                "telemetry": CompletenessTelemetry(
                    partial_results=True,
                    limit=1,
                    processed=1,
                ),
            }
        )


def test_dashboard_projects_exact_semantic_cap_without_private_fields() -> None:
    report = _report()
    report_issue = _dashboard_island(
        report,
        "bundleInspector-report-data",
    )["completeness"]["issues"][0]
    model_issue = _dashboard_island(
        report,
        "bundleInspector-dashboard-model",
    )["coverage"]["issues"][0]
    payload = json.dumps([report_issue, model_issue], sort_keys=True)

    assert report_issue == model_issue
    assert report_issue["code"] == SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE
    assert report_issue["details"] == {
        "partial_results": True,
        "limit": 2_000_000,
    }
    for forbidden in (
        '"semantic_evidence"',
        '"occurrence_classification"',
        "semantic_relation_work_cap",
        _PRIVATE,
    ):
        assert forbidden not in payload
    assert report.completeness.issues[0].code == _CODE
    assert report.completeness.issues[0].details == _exact_details()


@pytest.mark.parametrize(
    ("code", "stage", "details"),
    [
        (
            SEMANTIC_OCCURRENCE_CLASSIFICATION_BUDGET_EXHAUSTED_CODE,
            _STAGE,
            _exact_details(),
        ),
        (_CODE, _STAGE, {**_exact_details(), "private": _PRIVATE}),
        (_CODE, _STAGE, {**_exact_details(), "limit": True}),
        (_CODE, "parse", _exact_details()),
        ("analysis_issue", _STAGE, _exact_details()),
    ],
)
def test_dashboard_malformed_semantic_candidates_are_generic_and_private_free(
    code: str,
    stage: str,
    details: Mapping[str, object],
) -> None:
    report = _report(code=code, stage=stage, details=details)
    report_issue = _dashboard_island(
        report,
        "bundleInspector-report-data",
    )["completeness"]["issues"][0]
    model_issue = _dashboard_island(
        report,
        "bundleInspector-dashboard-model",
    )["coverage"]["issues"][0]
    payload = json.dumps([report_issue, model_issue], sort_keys=True)

    assert report_issue == model_issue
    assert report_issue["code"] == _CODE
    assert report_issue["stage"] == _STAGE
    assert report_issue["message"] == ("Analysis coverage was reduced (rule_analysis_incomplete)")
    assert report_issue["details"] == {}
    for forbidden in (
        '"semantic_evidence"',
        '"occurrence_classification"',
        "semantic_relation_work_cap",
        _PRIVATE,
    ):
        assert forbidden not in payload
    assert report.completeness.issues[0].code == code
    assert report.completeness.issues[0].stage == stage
    assert report.completeness.issues[0].details == details
