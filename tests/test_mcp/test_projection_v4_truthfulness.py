from __future__ import annotations

import pytest
from pydantic import ValidationError

from bundleInspector.core.correlation_quality import MAX_IJSON_INTEGER
from bundleInspector.core.runtime_observation import mark_runtime_observation
from bundleInspector.mcp_server.contract.canonical import (
    CanonicalizationError,
    canonical_json_bytes,
)
from bundleInspector.reporter.public_view import (
    PUBLIC_PROJECTION_SCHEMA_VERSION,
    PublicCorrelationQuality,
    PublicFinding,
    PublicReportProjector,
    PublicRuntimeObservation,
)
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

CORRELATION_COUNTER_FIELDS = (
    "candidate_attempts",
    "emitted",
    "duplicate_dropped",
    "truncated_candidates",
    "truncated_candidates_lower_bound",
    "truncated_candidates_unknown",
)
TRIAGE_BOOLEAN_FIELDS = (
    "is_noise",
    "confirmed",
    "likely_false_positive",
)


def _integer_schema(property_schema: dict[str, object]) -> dict[str, object]:
    alternatives = property_schema.get("anyOf")
    if isinstance(alternatives, list):
        for alternative in alternatives:
            if isinstance(alternative, dict) and alternative.get("type") == "integer":
                return alternative
    if property_schema.get("type") == "integer":
        return property_schema
    raise AssertionError("integer schema branch is missing")


def _finding(*, finding_id: str, tags: list[str]) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="rule",
        category=Category.ENDPOINT,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        title="Endpoint",
        evidence=Evidence(
            file_url="https://example.test/app.js",
            file_hash="a" * 64,
            line=1,
        ),
        extracted_value="/api/items",
        value_type="api_endpoint",
        tags=tags,
    )


def _report(*, tags: list[str]) -> Report:
    report = Report(
        id="report-v4",
        job_id="job-v4",
        findings=[_finding(finding_id="finding-v4", tags=tags)],
        config={
            "correlation_quality": {
                "revision": "correlation-quality-v1",
                "state": "complete",
                "reason_code": "correlation_analysis_complete",
                "candidate_attempts": 7,
                "emitted": 5,
                "duplicate_dropped": 2,
                "truncated_candidates": 0,
                "truncated_candidates_lower_bound": 0,
                "truncated_candidates_unknown": 0,
            }
        },
    )
    mark_runtime_observation(
        report,
        state="collected",
        observed_request_count=13,
        reason_code="collector_evidence_complete",
    )
    report.compute_summary()
    return report


@pytest.mark.parametrize(
    ("tag_count", "expected_truncated"),
    ((49, False), (50, False), (51, True)),
)
def test_public_v4_reports_exact_tag_cardinality_and_projection_loss(
    tag_count: int,
    expected_truncated: bool,
) -> None:
    report = _report(tags=[f"tag-{index}" for index in range(tag_count)])

    page = PublicReportProjector(b"k" * 32).project(report)
    finding = page.findings[0]

    assert page.schema_version == PUBLIC_PROJECTION_SCHEMA_VERSION
    assert finding.tags_total == tag_count
    assert finding.tags_truncated is expected_truncated
    assert len(finding.tags) == min(tag_count, 50)


def test_public_v4_projects_closed_runtime_and_correlation_quality() -> None:
    page = PublicReportProjector(b"k" * 32).project(_report(tags=[]))

    assert page.runtime_observation.model_dump(mode="json") == {
        "state": "available",
        "reason_code": None,
        "observed_request_count": 13,
    }
    assert page.correlation_quality.model_dump(mode="json") == {
        "state": "complete",
        "reason_code": "correlation_analysis_complete",
        "candidate_attempts": 7,
        "emitted": 5,
        "duplicate_dropped": 2,
        "truncated_candidates": 0,
        "truncated_candidates_lower_bound": 0,
        "truncated_candidates_unknown": 0,
    }


def test_public_v4_fails_closed_for_missing_observation_markers() -> None:
    report = Report(
        id="legacy-report",
        job_id="legacy-job",
        findings=[_finding(finding_id="legacy-finding", tags=[])],
    )

    page = PublicReportProjector(b"k" * 32).project(report)

    assert page.runtime_observation.model_dump(mode="json") == {
        "state": "unavailable",
        "reason_code": "runtime_observation_marker_missing",
        "observed_request_count": None,
    }
    assert page.correlation_quality.model_dump(mode="json") == {
        "state": "unavailable",
        "reason_code": "correlation_quality_marker_missing",
        "candidate_attempts": None,
        "emitted": None,
        "duplicate_dropped": None,
        "truncated_candidates": None,
        "truncated_candidates_lower_bound": None,
        "truncated_candidates_unknown": None,
    }


@pytest.mark.parametrize(
    "overrides",
    (
        {"candidate_attempts": 8},
        {
            "state": "truncated",
            "reason_code": "correlation_graph_truncated",
            "truncated_candidates": 7,
            "truncated_candidates_lower_bound": 9,
            "truncated_candidates_unknown": 1,
        },
        {
            "state": "truncated",
            "reason_code": "correlation_graph_truncated",
        },
    ),
)
def test_public_v4_rejects_impossible_correlation_quality(
    overrides: dict[str, object],
) -> None:
    payload: dict[str, object] = {
        "state": "complete",
        "reason_code": "correlation_analysis_complete",
        "candidate_attempts": 7,
        "emitted": 5,
        "duplicate_dropped": 2,
        "truncated_candidates": 0,
        "truncated_candidates_lower_bound": 0,
        "truncated_candidates_unknown": 0,
    }
    payload.update(overrides)

    with pytest.raises(ValidationError):
        PublicCorrelationQuality.model_validate(payload)


@pytest.mark.parametrize("invalid_count", (True, "13", 13.0))
def test_public_v4_runtime_count_is_nominally_strict(
    invalid_count: object,
) -> None:
    with pytest.raises(ValidationError):
        PublicRuntimeObservation(
            state="available",
            reason_code=None,
            observed_request_count=invalid_count,
        )


@pytest.mark.parametrize("field_name", CORRELATION_COUNTER_FIELDS)
@pytest.mark.parametrize("invalid_count", (True, "7", 7.0))
def test_public_v4_correlation_counters_are_nominally_strict(
    field_name: str,
    invalid_count: object,
) -> None:
    payload: dict[str, object] = {
        "state": "complete",
        "reason_code": "correlation_analysis_complete",
        "candidate_attempts": 7,
        "emitted": 5,
        "duplicate_dropped": 2,
        "truncated_candidates": 0,
        "truncated_candidates_lower_bound": 0,
        "truncated_candidates_unknown": 0,
    }
    payload[field_name] = invalid_count

    with pytest.raises(ValidationError):
        PublicCorrelationQuality.model_validate(payload)


def test_public_v4_counts_enforce_ijson_bound_in_models_schemas_and_canonical_json() -> None:
    runtime = PublicRuntimeObservation(
        state="available",
        reason_code=None,
        observed_request_count=MAX_IJSON_INTEGER,
    )
    complete_quality = PublicCorrelationQuality(
        state="complete",
        reason_code="correlation_analysis_complete",
        candidate_attempts=MAX_IJSON_INTEGER,
        emitted=MAX_IJSON_INTEGER,
        duplicate_dropped=0,
        truncated_candidates=0,
        truncated_candidates_lower_bound=0,
        truncated_candidates_unknown=0,
    )
    truncated_quality = PublicCorrelationQuality(
        state="truncated",
        reason_code="correlation_graph_truncated",
        candidate_attempts=0,
        emitted=0,
        duplicate_dropped=0,
        truncated_candidates=MAX_IJSON_INTEGER,
        truncated_candidates_lower_bound=MAX_IJSON_INTEGER,
        truncated_candidates_unknown=0,
    )
    unknown_quality = PublicCorrelationQuality(
        state="truncated",
        reason_code="correlation_graph_truncated",
        candidate_attempts=0,
        emitted=0,
        duplicate_dropped=0,
        truncated_candidates=0,
        truncated_candidates_lower_bound=MAX_IJSON_INTEGER,
        truncated_candidates_unknown=MAX_IJSON_INTEGER,
    )
    finding_payload = PublicReportProjector(b"k" * 32).project(
        _report(tags=[]),
    ).findings[0].model_dump(mode="json")
    finding_payload.update(
        tags_total=MAX_IJSON_INTEGER,
        tags_truncated=True,
    )
    finding = PublicFinding.model_validate(finding_payload)

    for model in (runtime, complete_quality, truncated_quality, unknown_quality):
        assert canonical_json_bytes(model.model_dump(mode="json"))
    assert canonical_json_bytes({"tags_total": finding.tags_total})
    with pytest.raises(CanonicalizationError):
        canonical_json_bytes({"count": MAX_IJSON_INTEGER + 1})

    runtime_schema = PublicRuntimeObservation.model_json_schema()["properties"]
    assert (
        _integer_schema(runtime_schema["observed_request_count"])["maximum"]
        == MAX_IJSON_INTEGER
    )
    quality_schema = PublicCorrelationQuality.model_json_schema()["properties"]
    for field_name in CORRELATION_COUNTER_FIELDS:
        assert (
            _integer_schema(quality_schema[field_name])["maximum"]
            == MAX_IJSON_INTEGER
        )
    finding_schema = PublicFinding.model_json_schema()["properties"]
    assert finding_schema["tags_total"]["maximum"] == MAX_IJSON_INTEGER


def test_public_v4_counts_reject_values_above_ijson_bound() -> None:
    with pytest.raises(ValidationError):
        PublicRuntimeObservation(
            state="available",
            reason_code=None,
            observed_request_count=MAX_IJSON_INTEGER + 1,
        )

    base_quality: dict[str, object] = {
        "state": "complete",
        "reason_code": "correlation_analysis_complete",
        "candidate_attempts": 7,
        "emitted": 5,
        "duplicate_dropped": 2,
        "truncated_candidates": 0,
        "truncated_candidates_lower_bound": 0,
        "truncated_candidates_unknown": 0,
    }
    for field_name in CORRELATION_COUNTER_FIELDS:
        payload = dict(base_quality)
        payload[field_name] = MAX_IJSON_INTEGER + 1
        with pytest.raises(ValidationError):
            PublicCorrelationQuality.model_validate(payload)

    finding = PublicReportProjector(b"k" * 32).project(
        _report(tags=[]),
    ).findings[0]
    finding_payload = finding.model_dump(mode="json")
    finding_payload.update(
        tags_total=MAX_IJSON_INTEGER + 1,
        tags_truncated=True,
    )
    with pytest.raises(ValidationError):
        PublicFinding.model_validate(finding_payload)


@pytest.mark.parametrize("field_name", TRIAGE_BOOLEAN_FIELDS)
@pytest.mark.parametrize("invalid_boolean", (0, 1, "false", "true"))
def test_public_v4_triage_booleans_are_strict(
    field_name: str,
    invalid_boolean: object,
) -> None:
    finding = PublicReportProjector(b"k" * 32).project(
        _report(tags=[]),
    ).findings[0]
    payload = finding.model_dump(mode="json")
    payload[field_name] = invalid_boolean

    with pytest.raises(ValidationError):
        PublicFinding.model_validate(payload)
    assert PublicFinding.model_json_schema()["properties"][field_name]["type"] == "boolean"


@pytest.mark.parametrize(
    "overrides",
    (
        {"tags_total": True},
        {"tags_total": "1"},
        {"tags_total": 1.0},
        {"tags_truncated": 1},
        {
            "tags": [f"tag-{index}" for index in range(51)],
            "tags_total": 51,
            "tags_truncated": False,
        },
        {
            "tags": ["a", "b"],
            "tags_total": 1,
            "tags_truncated": False,
        },
        {
            "tags": ["a"],
            "tags_total": 2,
            "tags_truncated": False,
        },
    ),
)
def test_public_v4_rejects_invalid_tag_projection_shapes(
    overrides: dict[str, object],
) -> None:
    finding = PublicReportProjector(b"k" * 32).project(
        _report(tags=[]),
    ).findings[0]
    payload = finding.model_dump(mode="json")
    payload.update(overrides)

    with pytest.raises(ValidationError):
        PublicFinding.model_validate(payload)
