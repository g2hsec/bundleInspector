"""PrivilegedAnalysisProjector — I1 passive projection (sub-increment 2b).

Covers the projection semantics and the security invariants: no credential ever crosses the boundary
(MCP-AI-040/042), remote/local schema parity with explicit marker-driven availability (MCP-AI-003),
tier-separated opaque IDs (MCP-AI-004/030), and revision/principal-bound cursors
(MCP-AI-006/011/030).
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import FrozenInstanceError, dataclass
from typing import Literal

import pytest

from bundleInspector.core.report_context import (
    dashboard_finding_ref,
    dashboard_join_references,
    provision_dashboard_join_context,
)
from bundleInspector.core.report_finalizer import mark_report_presentation_only
from bundleInspector.core.runtime_observation import (
    RUNTIME_OBSERVATION_CONFIG_KEY,
    RUNTIME_OBSERVATION_REVISION,
    RuntimeObservationState,
    mark_runtime_observation,
)
from bundleInspector.mcp_server.contract import AnalysisKind, FindingQuery, FindingSortKey
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.mcp_server.privileged import (
    PrivilegedAnalysisProjector,
    PrivilegedCursorError,
    PrivilegedProjectionError,
)
from bundleInspector.reporter.public_view import opaque_public_id
from bundleInspector.storage.models import (
    AnalysisCompleteness,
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

SECRET = "sk_live_ARBITRARY_CANARY_9af750bc1abcdef0123456789"
KEY = b"k" * 32


@dataclass(frozen=True)
class _RuntimeInt:
    value: int = 1


def _unchecked_runtime_int(value: object) -> int:
    holder = _RuntimeInt()
    object.__setattr__(holder, "value", value)
    return holder.value


def _report() -> Report:
    findings = []
    for index in range(6):
        findings.append(
            Finding(
                rule_id=f"rule-{SECRET}",
                category=Category.ENDPOINT if index % 2 else Category.SECRET,
                severity=Severity.HIGH if index < 2 else Severity.MEDIUM,
                confidence=Confidence.HIGH if index % 2 else Confidence.MEDIUM,
                title=f"Finding {index} {SECRET}",
                evidence=Evidence(
                    file_url=f"https://user:pw@example.com/app{index}.js?token={SECRET}",
                    file_hash="h",
                    line=index + 1,
                    snippet=f"const k = '{SECRET}'",
                ),
                extracted_value=SECRET,
                masked_value="sk_l***6789",
                value_type="api_endpoint" if index % 2 else f"type-{SECRET}",
                tags=[f"tag-{SECRET}", "endpoint"],
                risk_score=0.1 * index,
                risk_tier=RiskTier.P1,
                metadata={
                    "confirmed": index == 0,
                    "likely_fp": index == 5,
                    "request_contract": {"method": "GET", "url": "/a"} if index % 2 else None,
                },
            )
        )
    findings[5].metadata["third_party_file"] = "https://vendor.example.com/lib.js"
    asset = JSAsset(
        id="asset-1", url="https://example.com/app0.js", content=SECRET.encode(),
        content_hash="abc", size=10, language_hint="javascript",
    )
    correlation = Correlation(
        id="cor-1", edge_type=EdgeType.TAINT, source_finding_id=findings[0].id,
        target_finding_id=findings[1].id, confidence=Confidence.HIGH, reasoning=f"r {SECRET}",
        metadata={"leaked": SECRET},
    )
    findings[0].correlation_ids = [correlation.id]
    cluster = Cluster(id="cl-1", name=f"C {SECRET}", finding_ids=[findings[0].id])
    report = Report(
        id="report-1", job_id="job-1", seed_urls=[f"https://user:pw@example.com/?t={SECRET}"],
        findings=findings, assets=[asset], correlations=[correlation], clusters=[cluster],
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[CompletenessIssue(code=f"code-{SECRET}", stage=f"parse-{SECRET}",
                                      message=f"m {SECRET}", affected_count=3)],
        ),
    )
    mark_runtime_observation(
        report,
        state="not_collected",
        observed_request_count=0,
        reason_code="analysis_mode_local",
    )
    report.compute_summary()
    return report


def _projector() -> PrivilegedAnalysisProjector:
    return PrivilegedAnalysisProjector(KEY)


def _all_output_blob(projector: PrivilegedAnalysisProjector, report: Report) -> str:
    manifest = projector.build_manifest(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1")
    context = projector.finding_context(report, report.findings[0], analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1")
    completeness = projector.completeness(report)
    blob = json.dumps(manifest.model_dump(mode="json"))
    blob += json.dumps(context.model_dump(mode="json"))
    blob += json.dumps(completeness.model_dump(mode="json"))
    cursor: str | None = None
    while True:
        page = projector.query_findings(
            report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1",
            principal_id="alice", limit=2, cursor=cursor,
        )
        blob += json.dumps(page.model_dump(mode="json"))
        cursor = page.next_cursor
        if cursor is None:
            break
    return blob


# --- security: no credential crosses the boundary (MCP-AI-040/042) ------------------------------


def test_no_raw_secret_userinfo_or_internal_id_in_any_projected_output() -> None:
    blob = _all_output_blob(_projector(), _report())
    assert SECRET not in blob
    assert SECRET.lower() not in blob.lower()
    assert "user:pw" not in blob
    assert "report-1" not in blob and "job-1" not in blob
    # raw stage/code carrying the secret are redacted, not passed through
    assert f"parse-{SECRET}" not in blob and f"code-{SECRET}" not in blob
    # raw asset content / snippet never appear
    assert "const k =" not in blob


def test_privileged_ids_are_tier_separated_from_public_ids() -> None:
    report = _report()
    projector = _projector()
    page = projector.query_findings(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1", principal_id="alice", limit=1)
    privileged_id = page.findings[0].finding_id
    assert privileged_id.startswith("priv-finding-")
    # the public projector's id for the same raw finding differs
    public_id = opaque_public_id(KEY, "finding", report.findings[0].id, namespace="report-1")
    assert privileged_id != public_id
    assert page.analysis_ref.analysis_id.startswith("priv-analysis-")


# --- manifest -----------------------------------------------------------------------------------


def test_manifest_reports_counts_and_availability() -> None:
    report = _report()
    projector = _projector()
    manifest = projector.build_manifest(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1")
    assert manifest.counts.findings == 6 and manifest.counts.correlations == 1
    features = {f.feature: f.state.value for f in manifest.feature_availability}
    assert features["runtime_observation"] == "not_collected"
    assert features["correlations"] == "available"
    assert features["external_validation"] == "not_collected"
    # rule identities are redacted (the fixture rule_id embeds the secret)
    assert all(SECRET not in rule for rule in manifest.rule_identities)


def test_manifest_and_context_emit_complete_unique_availability_registries() -> None:
    report = _report()
    projector = _projector()
    manifest = projector.build_manifest(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
    )
    assert manifest.parser_identities == tuple(sorted(set(manifest.parser_identities)))
    assert manifest.rule_identities == tuple(sorted(set(manifest.rule_identities)))
    assert manifest.correlator_identities == tuple(
        sorted(set(manifest.correlator_identities))
    )
    assert {feature.feature for feature in manifest.feature_availability} == {
        "runtime_observation",
        "source_slice",
        "request_contract",
        "flow_path",
        "correlations",
        "provenance",
        "completeness",
        "external_validation",
    }
    assert len(manifest.feature_availability) == 8
    assert len({stage.stage for stage in manifest.stage_completeness}) == len(
        manifest.stage_completeness
    )
    for row in (*manifest.feature_availability, *manifest.stage_completeness):
        assert (row.reason_code is None) is (
            row.state.value == "available"
        )

    context = projector.finding_context(
        report,
        report.findings[0],
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
    )
    assert {link.component.value for link in context.links} == {
        "source_slice",
        "request_contract",
        "flow_path",
        "provenance",
        "completeness",
        "correlations",
        "validation",
    }
    assert len(context.links) == 7
    for link in context.links:
        assert (link.reason_code is None) is (link.state.value == "available")
        if link.anchor is not None:
            assert link.component.value == "source_slice"
            assert link.state.value == "available"


def test_remote_and_local_share_schema_and_do_not_infer_runtime_collection_from_kind() -> None:
    report = _report()
    projector = _projector()
    local = projector.build_manifest(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1")
    remote = projector.build_manifest(report, analysis_kind=AnalysisKind.REMOTE, raw_analysis_key="report-1")
    # The marker, not analysis_kind, determines runtime availability.
    assert set(local.model_dump(mode="json")) == set(remote.model_dump(mode="json"))
    local_rt = {f.feature: f.state.value for f in local.feature_availability}["runtime_observation"]
    remote_rt = {f.feature: f.state.value for f in remote.feature_availability}["runtime_observation"]
    assert local_rt == remote_rt == "not_collected"
    assert local.ref.analysis_kind is AnalysisKind.LOCAL and remote.ref.analysis_kind is AnalysisKind.REMOTE


@pytest.mark.parametrize(
    ("state", "reason_code", "observed_request_count", "expected", "expected_reason"),
    [
        ("collected", "collector_evidence_complete", 2, "available", None),
        (
            "not_collected",
            "collector_evidence_unavailable",
            0,
            "not_collected",
            "collector_evidence_unavailable",
        ),
        (
            "partial",
            "collector_evidence_incomplete",
            2,
            "truncated",
            "collector_evidence_incomplete",
        ),
    ],
)
def test_runtime_observation_availability_comes_from_canonical_marker(
    state: RuntimeObservationState,
    reason_code: str,
    observed_request_count: int,
    expected: str,
    expected_reason: str | None,
) -> None:
    report = _report()
    mark_runtime_observation(
        report,
        state=state,
        observed_request_count=observed_request_count,
        reason_code=reason_code,
    )
    projector = _projector()
    for kind in (AnalysisKind.LOCAL, AnalysisKind.REMOTE):
        manifest = projector.build_manifest(
            report, analysis_kind=kind, raw_analysis_key="report-1"
        )
        runtime = next(
            feature
            for feature in manifest.feature_availability
            if feature.feature == "runtime_observation"
        )
        assert runtime.state.value == expected
        assert runtime.reason_code == expected_reason


def test_missing_or_malformed_runtime_marker_is_explicitly_unavailable() -> None:
    report = _report()
    report.config.pop(RUNTIME_OBSERVATION_CONFIG_KEY)
    projector = _projector()
    for kind in (AnalysisKind.LOCAL, AnalysisKind.REMOTE):
        manifest = projector.build_manifest(
            report, analysis_kind=kind, raw_analysis_key="report-1"
        )
        runtime = next(
            feature
            for feature in manifest.feature_availability
            if feature.feature == "runtime_observation"
        )
        assert runtime.state.value == "unavailable"
        assert runtime.reason_code == "runtime_observation_marker_missing"

    report.config[RUNTIME_OBSERVATION_CONFIG_KEY] = {"state": "collected"}
    malformed = projector.build_manifest(
        report, analysis_kind=AnalysisKind.REMOTE, raw_analysis_key="report-1"
    )
    runtime = next(
        feature
        for feature in malformed.feature_availability
        if feature.feature == "runtime_observation"
    )
    assert runtime.state.value == "unavailable"
    assert runtime.reason_code == "runtime_observation_marker_missing"


def test_runtime_marker_reason_is_redacted_before_projection() -> None:
    report = _report()
    report.config[RUNTIME_OBSERVATION_CONFIG_KEY] = {
        "revision": RUNTIME_OBSERVATION_REVISION,
        "state": "partial",
        "observed_request_count": 1,
        "reason_code": SECRET,
    }
    manifest = _projector().build_manifest(
        report, analysis_kind=AnalysisKind.REMOTE, raw_analysis_key="report-1"
    )
    runtime = next(
        feature
        for feature in manifest.feature_availability
        if feature.feature == "runtime_observation"
    )
    assert runtime.state.value == "unavailable"
    assert runtime.reason_code == "runtime_observation_marker_missing"
    assert SECRET not in manifest.model_dump_json()


def test_runtime_marker_accepts_legacy_resume_reason_but_normalizes_unknown() -> None:
    report = _report()
    mark_runtime_observation(
        report,
        state="partial",
        observed_request_count=0,
        reason_code="legacy_resume_runtime_observation_unknown",
    )
    legacy = _projector().build_manifest(
        report,
        analysis_kind=AnalysisKind.REMOTE,
        raw_analysis_key="report-1",
    )
    runtime = next(
        feature
        for feature in legacy.feature_availability
        if feature.feature == "runtime_observation"
    )
    assert runtime.reason_code == "legacy_resume_runtime_observation_unknown"

    private_reason = r"/home/alice/project<private>/secret.txt"
    report.config[RUNTIME_OBSERVATION_CONFIG_KEY] = {
        "revision": RUNTIME_OBSERVATION_REVISION,
        "state": "partial",
        "observed_request_count": 0,
        "reason_code": private_reason,
    }
    unknown = _projector().build_manifest(
        report,
        analysis_kind=AnalysisKind.REMOTE,
        raw_analysis_key="report-1",
    )
    runtime = next(
        feature
        for feature in unknown.feature_availability
        if feature.feature == "runtime_observation"
    )
    assert runtime.state.value == "unavailable"
    assert runtime.reason_code == "runtime_observation_marker_missing"
    assert private_reason not in unknown.model_dump_json()


def test_stage_completeness_is_sorted_aggregated_and_order_invariant() -> None:
    issues = [
        CompletenessIssue(
            code="rule_analysis_incomplete",
            stage="analyze",
            message="retryable analysis",
            retryable=True,
            affected_count=3,
        ),
        CompletenessIssue(
            code="crawl_url_blocked",
            stage="collect",
            message="permanent collection loss",
            retryable=False,
            affected_count=2,
        ),
        CompletenessIssue(
            code="crawl_transient_failure",
            stage="collect",
            message="retryable collection loss",
            retryable=True,
            affected_count=5,
        ),
    ]

    def projected(rows: list[CompletenessIssue]) -> tuple[dict[str, object], ...]:
        report = _report()
        report.completeness = AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=rows,
        )
        manifest = _projector().build_manifest(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key="report-1",
        )
        return tuple(
            item.model_dump(mode="json")
            for item in manifest.stage_completeness
        )

    forward = projected(issues)
    reverse = projected(list(reversed(issues)))
    assert forward == reverse
    assert forward == (
        {
            "stage": "analyze",
            "state": "unavailable",
            "reason_code": "retryable",
            "affected_count": 3,
        },
        {
            "stage": "collect",
            "state": "failed",
            "reason_code": "analysis_issue",
            "affected_count": 7,
        },
    )


# --- revision ----------------------------------------------------------------------------------


def test_analysis_revision_is_deterministic_and_content_sensitive() -> None:
    projector = _projector()
    report = _report()  # one report — Finding.id is a random uuid, so reuse the same instance
    a = projector.analysis_ref(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1")
    b = projector.analysis_ref(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1")
    assert a.analysis_revision == b.analysis_revision
    assert a.projection_revision == b.projection_revision
    report.findings[0].severity = Severity.LOW
    c = projector.analysis_ref(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1")
    assert c.analysis_revision != a.analysis_revision


def test_analysis_revision_is_a_keyed_analysis_scoped_commitment() -> None:
    report = _report()
    report.findings[0].title = "password1"
    projector = PrivilegedAnalysisProjector(b"k" * 32)
    observed = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="analysis-a",
    ).analysis_revision
    assert observed == projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="analysis-a",
    ).analysis_revision

    attacker_key = b"x" * 32
    candidates: list[str] = []
    for password in ("password1", "password2"):
        candidate = report.model_copy(deep=True)
        candidate.findings[0].title = password
        candidates.append(
            PrivilegedAnalysisProjector(attacker_key).analysis_ref(
                candidate,
                analysis_kind=AnalysisKind.LOCAL,
                raw_analysis_key="analysis-a",
            ).analysis_revision
        )
    assert observed not in candidates
    assert observed != projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="analysis-b",
    ).analysis_revision


def test_dashboard_join_context_reissue_changes_revision_and_invalidates_cursor() -> None:
    report = _report()
    assert provision_dashboard_join_context(report) is True
    first_join = dashboard_join_references(report)
    assert first_join is not None
    projector = _projector()
    first_ref = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
    )
    cursor = _first_cursor(projector, report)

    report.dashboard_join_context = None
    for finding in report.findings:
        finding.dashboard_join_context = None
    assert provision_dashboard_join_context(report) is True
    second_join = dashboard_join_references(report)
    assert second_join is not None and second_join != first_join
    second_ref = projector.analysis_ref(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
    )

    assert second_ref.analysis_revision != first_ref.analysis_revision
    assert second_ref.projection_revision != first_ref.projection_revision
    with pytest.raises(PrivilegedCursorError):
        projector.query_findings(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key="report-1",
            principal_id="alice",
            limit=2,
            cursor=cursor,
        )


def test_model_visible_cursor_pins_are_keyed_not_candidate_sha256_verifiers() -> None:
    report = _report()
    projector = _projector()
    policy = "policy-v1"
    first = projector.query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
        principal_id="alice",
        policy_revision=policy,
        limit=1,
    )
    assert first.next_cursor is not None
    packed = base64.urlsafe_b64decode(
        first.next_cursor + "=" * (-len(first.next_cursor) % 4)
    )
    payload = json.loads(packed[:-32])
    encoded = json.dumps(payload, sort_keys=True)
    assert policy not in encoded
    assert hashlib.sha256(policy.encode()).hexdigest()[:16] not in encoded
    assert "policy_revision_mac" in payload
    assert "policy_revision" not in payload


@pytest.mark.parametrize(
    "mutate",
    [
        lambda report: setattr(report.findings[0].evidence, "line", 99),
        lambda report: report.findings[1].metadata["request_contract"].update(method="PATCH"),
        lambda report: report.findings[0].metadata.update(
            flow_path=[{"kind": "assignment", "line": 11}]
        ),
        lambda report: setattr(report.assets[0], "language_hint", "typescript"),
        lambda report: setattr(report.assets[0], "normalized_hash", "normalized-v2"),
        lambda report: setattr(report.correlations[0], "reasoning", "changed reasoning"),
        lambda report: setattr(report.completeness.issues[0], "code", "changed-code"),
    ],
    ids=(
        "evidence-line",
        "request-contract",
        "flow-path",
        "asset-language",
        "normalized-hash",
        "correlation-reasoning",
        "completeness-issue",
    ),
)
def test_analysis_revision_binds_material_facts_across_every_evidence_family(mutate) -> None:
    projector = _projector()
    report = _report()
    before = projector.analysis_ref(
        report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1"
    ).analysis_revision
    mutate(report)
    after = projector.analysis_ref(
        report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1"
    ).analysis_revision
    assert after != before


def test_analysis_revision_is_invariant_to_top_level_entity_order() -> None:
    projector = _projector()
    report = _report()
    reordered = report.model_copy(deep=True)
    reordered.findings.reverse()
    reordered.assets.reverse()
    reordered.correlations.reverse()
    reordered.clusters.reverse()
    original = projector.analysis_ref(
        report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1"
    )
    changed_order = projector.analysis_ref(
        reordered, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1"
    )
    assert changed_order.analysis_revision == original.analysis_revision


def test_projection_revision_binds_analysis_kind_without_changing_analysis_revision() -> None:
    projector = _projector()
    report = _report()
    local = projector.analysis_ref(
        report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1"
    )
    remote = projector.analysis_ref(
        report, analysis_kind=AnalysisKind.REMOTE, raw_analysis_key="report-1"
    )
    assert remote.analysis_revision == local.analysis_revision
    assert remote.projection_revision != local.projection_revision


def test_analysis_revision_binds_report_identity_used_by_dashboard_refs() -> None:
    projector = _projector()
    report = _report()
    changed_identity = report.model_copy(deep=True)
    changed_identity.id = "report-2"
    original = projector.analysis_ref(
        report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1"
    )
    changed = projector.analysis_ref(
        changed_identity, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1"
    )
    assert changed.analysis_revision != original.analysis_revision


def test_analysis_revision_binds_validated_runtime_marker_content_and_missing_state() -> None:
    projector = _projector()
    report = _report()

    def revision() -> str:
        return projector.analysis_ref(
            report, analysis_kind=AnalysisKind.REMOTE, raw_analysis_key="report-1"
        ).analysis_revision

    initial = revision()
    mark_runtime_observation(
        report,
        state="not_collected",
        observed_request_count=0,
        reason_code="collector_evidence_unavailable",
    )
    after_reason = revision()
    assert after_reason != initial
    mark_runtime_observation(
        report,
        state="collected",
        observed_request_count=1,
        reason_code="collector_evidence_complete",
    )
    collected_once = revision()
    assert collected_once != after_reason
    mark_runtime_observation(
        report,
        state="collected",
        observed_request_count=2,
        reason_code="collector_evidence_complete",
    )
    after_count = revision()
    assert after_count != collected_once
    mark_runtime_observation(
        report,
        state="partial",
        observed_request_count=2,
        reason_code="collector_evidence_incomplete",
    )
    after_state = revision()
    assert after_state != after_count
    report.config.pop(RUNTIME_OBSERVATION_CONFIG_KEY)
    assert revision() != after_state


# --- query: filter, sort, pagination -----------------------------------------------------------


def test_query_filters_by_exact_fields() -> None:
    report = _report()
    projector = _projector()

    def run(query: FindingQuery) -> int:
        return projector.query_findings(
            report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1",
            principal_id="alice", query=query, limit=100,
        ).total

    assert run(FindingQuery(category="secret")) == 3
    assert run(FindingQuery(category="endpoint")) == 3
    assert run(FindingQuery(severity="high")) == 2
    assert run(FindingQuery(confidence="high")) == 3
    assert run(FindingQuery(tag="endpoint")) == 6
    assert run(FindingQuery(tag="does-not-exist")) == 0


@pytest.mark.parametrize(
    ("field", "expected_total"),
    (("value_type", 3), ("tag", 6)),
)
def test_secret_bearing_filters_match_only_the_projected_summary_surface(
    field: str,
    expected_total: int,
) -> None:
    report = _report()
    projector = _projector()
    unfiltered = projector.query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
        principal_id="alice",
        limit=100,
    )
    projected = (
        unfiltered.findings[0].value_type
        if field == "value_type"
        else unfiltered.findings[0].tags[0]
    )
    assert projected is not None and SECRET not in projected
    raw_correct = f"type-{SECRET}" if field == "value_type" else f"tag-{SECRET}"
    raw_wrong = raw_correct[:-1] + ("0" if raw_correct[-1] != "0" else "1")

    def query(value: str) -> dict[str, object]:
        finding_query = (
            FindingQuery(value_type=value)
            if field == "value_type"
            else FindingQuery(tag=value)
        )
        page = projector.query_findings(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key="report-1",
            principal_id="alice",
            query=finding_query,
            limit=100,
        )
        return page.model_dump(mode="json")

    assert query(raw_correct) == query(raw_wrong)
    assert query(raw_correct)["total"] == 0
    assert query(projected)["total"] == expected_total


@pytest.mark.parametrize(
    ("title", "literal"),
    (("Straße endpoint", "STRASSE"), ("ΟΣ endpoint", "οσ")),
)
def test_literal_filter_uses_unicode_casefold(title: str, literal: str) -> None:
    report = _report()
    report.findings[0].title = title
    page = _projector().query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
        principal_id="alice",
        query=FindingQuery(literal=literal),
        limit=100,
    )
    assert page.total == 1
    assert page.findings[0].title == title


def test_projected_filter_cursor_binds_digest_without_filter_plaintext() -> None:
    report = _report()
    projector = _projector()
    projected_value_type = projector.query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
        principal_id="alice",
        limit=100,
    ).findings[0].value_type
    assert projected_value_type is not None
    query = FindingQuery(value_type=projected_value_type)
    first = projector.query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
        principal_id="alice",
        query=query,
        limit=1,
    )
    assert first.next_cursor is not None
    assert SECRET not in first.next_cursor
    second = projector.query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
        principal_id="alice",
        query=query,
        limit=1,
        cursor=first.next_cursor,
    )
    assert second.returned == 1
    with pytest.raises(PrivilegedCursorError):
        projector.query_findings(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key="report-1",
            principal_id="alice",
            query=FindingQuery(value_type=f"type-{SECRET}"),
            limit=1,
            cursor=first.next_cursor,
        )


def test_confirmed_finding_is_never_projected_as_noise() -> None:
    report = _report()
    finding = report.findings[0]
    finding.metadata["confirmed"] = True
    finding.metadata["likely_fp"] = True
    finding.metadata["third_party_file"] = "vendor-dir"
    projector = _projector()

    summary = projector.project_finding_summary(
        report,
        finding,
        projector._replacements(report),
        scope="report-1",
    )

    assert summary.confirmed is True
    assert summary.is_noise is False
    assert summary.likely_false_positive is True


def test_dashboard_finding_ref_matches_shared_helper_and_filters_exactly() -> None:
    report = _report()
    assert provision_dashboard_join_context(report) is True
    projector = _projector()
    target = report.findings[3]
    selector = dashboard_finding_ref(report, target)
    page = projector.query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
        principal_id="alice",
        query=FindingQuery(dashboard_finding_ref=selector),
        limit=100,
    )
    assert page.total == 1
    assert page.findings[0].dashboard_finding_ref == selector
    assert page.findings[0].finding_id == projector.finding_id(target.id, "report-1")

    missing = projector.query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
        principal_id="alice",
        query=FindingQuery(dashboard_finding_ref=f"dashboard-finding-{'0' * 32}"),
        limit=100,
    )
    assert missing.total == 0


@pytest.mark.parametrize("sort", list(FindingSortKey))
def test_query_pagination_is_a_complete_unique_stable_partition(sort: FindingSortKey) -> None:
    report = _report()
    projector = _projector()
    full = projector.query_findings(
        report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1",
        principal_id="alice", query=FindingQuery(sort=sort), limit=100,
    )
    paged: list[str] = []
    cursor: str | None = None
    while True:
        page = projector.query_findings(
            report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1",
            principal_id="alice", query=FindingQuery(sort=sort), limit=2, cursor=cursor,
        )
        assert page.total == full.total
        paged.extend(f.finding_id for f in page.findings)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert paged == [f.finding_id for f in full.findings]  # same order across page sizes
    assert len(paged) == len(set(paged)) == 6


@pytest.mark.parametrize("limit", [True, 0, 101, 1.5, "1"])
def test_query_rejects_invalid_limit(limit: object) -> None:
    with pytest.raises(PrivilegedProjectionError):
        _projector().query_findings(
            _report(), analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1",
            principal_id="alice", limit=_unchecked_runtime_int(limit),
        )


# --- cursor binding ----------------------------------------------------------------------------


def _first_cursor(
    projector: PrivilegedAnalysisProjector,
    report: Report,
    *,
    policy_revision: str = "",
) -> str:
    page = projector.query_findings(
        report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1",
        principal_id="alice", policy_revision=policy_revision, limit=2,
    )
    assert page.next_cursor is not None
    return page.next_cursor


def test_cursor_is_bound_to_revision_principal_and_filters() -> None:
    projector = _projector()
    report = _report()
    cursor = _first_cursor(projector, report)

    # content change -> new revision -> stale cursor rejected
    mutated = _report()
    mutated.findings[0].title = "changed"
    with pytest.raises(PrivilegedProjectionError):
        projector.query_findings(mutated, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1", principal_id="alice", limit=2, cursor=cursor)

    # different principal rejected
    with pytest.raises(PrivilegedProjectionError):
        projector.query_findings(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1", principal_id="bob", limit=2, cursor=cursor)

    # different filter rejected
    with pytest.raises(PrivilegedProjectionError):
        projector.query_findings(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1", principal_id="alice", query=FindingQuery(category="secret"), limit=2, cursor=cursor)

    # tampered / oversized cursor rejected
    tampered = cursor[:-1] + ("A" if cursor[-1] != "A" else "B")
    with pytest.raises(PrivilegedProjectionError):
        projector.query_findings(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1", principal_id="alice", limit=2, cursor=tampered)
    with pytest.raises(PrivilegedProjectionError):
        projector.query_findings(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1", principal_id="alice", limit=2, cursor="A" * 4097)


def test_a_cursor_from_a_different_signing_key_is_rejected() -> None:
    report = _report()
    foreign = _first_cursor(PrivilegedAnalysisProjector(b"x" * 32), report)
    with pytest.raises(PrivilegedProjectionError):
        _projector().query_findings(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1", principal_id="alice", limit=2, cursor=foreign)


def test_cursor_is_bound_to_policy_revision() -> None:
    projector = _projector()
    report = _report()
    cursor = _first_cursor(projector, report, policy_revision="policy-a")
    with pytest.raises(PrivilegedProjectionError):
        projector.query_findings(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key="report-1",
            principal_id="alice",
            policy_revision="policy-b",
            limit=2,
            cursor=cursor,
        )


def test_prepared_finding_queries_preserve_all_filter_sort_dtos_and_cursors() -> None:
    report = _report()
    assert provision_dashboard_join_context(report) is True
    projector = _projector()
    baseline = projector.query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-1",
        principal_id="alice",
        limit=100,
    )
    selector = dashboard_finding_ref(report, report.findings[3])
    assert selector is not None
    sample = baseline.findings[0]
    assert sample.value_type is not None and sample.tags
    queries = (
        FindingQuery(),
        FindingQuery(category=sample.category),
        FindingQuery(severity=sample.severity),
        FindingQuery(confidence=sample.confidence),
        FindingQuery(risk_tier=sample.risk_tier),
        FindingQuery(value_type=sample.value_type),
        FindingQuery(tag=sample.tags[0]),
        FindingQuery(is_noise=sample.is_noise),
        FindingQuery(confirmed=True),
        FindingQuery(likely_false_positive=True),
        FindingQuery(literal="finding"),
        FindingQuery(dashboard_finding_ref=selector),
        *(FindingQuery(sort=sort) for sort in FindingSortKey),
    )

    for query in queries:
        prepared = projector.prepare_finding_query(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key="report-1",
            principal_id="alice",
            policy_revision="policy-a",
            query=query,
        )
        direct = projector.query_findings(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key="report-1",
            principal_id="alice",
            policy_revision="policy-a",
            query=query,
            limit=2,
        )
        from_prepared = projector.query_prepared_findings(prepared, limit=2)
        assert from_prepared.model_dump(mode="json") == direct.model_dump(mode="json")
        assert from_prepared.next_cursor == direct.next_cursor
        if direct.next_cursor is not None:
            direct_next = projector.query_findings(
                report,
                analysis_kind=AnalysisKind.LOCAL,
                raw_analysis_key="report-1",
                principal_id="alice",
                policy_revision="policy-a",
                query=query,
                limit=2,
                cursor=direct.next_cursor,
            )
            prepared_next = projector.query_prepared_findings(
                prepared,
                limit=2,
                cursor=from_prepared.next_cursor,
            )
            assert prepared_next.model_dump(mode="json") == direct_next.model_dump(mode="json")


def test_prepared_finding_query_is_frozen_redacted_and_exactly_weighted() -> None:
    report = _report()
    projector = _projector()
    prepared = projector.prepare_finding_query(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="RAW_ANALYSIS_CANARY",
        principal_id="RAW_PRINCIPAL_CANARY",
        policy_revision="RAW_POLICY_CANARY",
    )

    assert not hasattr(prepared, "__dict__")
    assert isinstance(prepared._findings, tuple)
    assert all(isinstance(item, bytes) for item in prepared._findings)
    assert prepared.estimated_items == len(prepared._findings) == len(report.findings)
    assert prepared.estimated_bytes == (
        len(canonical_json_bytes({
            "analysis_ref": prepared.analysis_ref.model_dump(mode="json"),
            "principal": prepared.principal_binding,
            "policy_revision_mac": prepared.policy_revision_mac,
            "filter_mac": prepared.filter_mac,
        }))
        + sum(len(item) for item in prepared._findings)
    )
    retained_blob = b"".join(prepared._findings)
    assert SECRET.encode() not in retained_blob
    prepared_repr = repr(prepared)
    assert "RAW_ANALYSIS_CANARY" not in prepared_repr
    assert "RAW_PRINCIPAL_CANARY" not in prepared_repr
    assert "RAW_POLICY_CANARY" not in prepared_repr
    with pytest.raises(FrozenInstanceError):
        prepared.__setattr__("filter_mac", "forged")


def test_prepared_finding_cursor_rejects_context_tamper_and_changed_revision(
    monkeypatch,
) -> None:
    report = _report()
    projector = _projector()

    def prepare(**overrides):
        arguments = {
            "analysis_kind": AnalysisKind.LOCAL,
            "raw_analysis_key": "report-1",
            "principal_id": "alice",
            "policy_revision": "policy-a",
            "query": FindingQuery(sort=FindingSortKey.SEVERITY),
        }
        arguments.update(overrides)
        return projector.prepare_finding_query(report, **arguments)

    prepared = prepare()
    first = projector.query_prepared_findings(prepared, limit=2)
    assert first.next_cursor is not None
    decoded = 0
    original_page_item = projector._finding_summary_from_prepared

    def count_page_item(encoded: bytes):
        nonlocal decoded
        decoded += 1
        return original_page_item(encoded)

    monkeypatch.setattr(projector, "_finding_summary_from_prepared", count_page_item)
    alternate_snapshots = (
        prepare(principal_id="bob"),
        prepare(policy_revision="policy-b"),
        prepare(query=FindingQuery(category="secret")),
        prepare(query=FindingQuery(sort=FindingSortKey.CONFIDENCE)),
        prepare(analysis_kind=AnalysisKind.REMOTE),
        prepare(raw_analysis_key="report-2"),
    )
    for alternate in alternate_snapshots:
        with pytest.raises(PrivilegedCursorError):
            projector.query_prepared_findings(
                alternate,
                limit=2,
                cursor=first.next_cursor,
            )
    with pytest.raises(PrivilegedCursorError):
        projector.query_prepared_findings(prepared, limit=3, cursor=first.next_cursor)

    tampered = first.next_cursor[:-1] + ("A" if first.next_cursor[-1] != "A" else "B")
    with pytest.raises(PrivilegedCursorError):
        projector.query_prepared_findings(prepared, limit=2, cursor=tampered)
    with pytest.raises(PrivilegedCursorError):
        PrivilegedAnalysisProjector(b"x" * 32).query_prepared_findings(
            prepared,
            limit=2,
            cursor=first.next_cursor,
        )
    assert decoded == 0

    report.findings[0].title = "changed after preparation"
    changed = prepare()
    with pytest.raises(PrivilegedCursorError):
        projector.query_prepared_findings(changed, limit=2, cursor=first.next_cursor)
    stable = projector.query_prepared_findings(
        prepared,
        limit=2,
        cursor=first.next_cursor,
    )
    assert stable.analysis_ref == first.analysis_ref
    assert decoded == stable.returned == 2


def test_prepared_finding_10k_full_drain_runs_one_prepare_and_limit_bounded_pages(
    monkeypatch,
) -> None:
    count = 10_000
    report = _report()
    template = report.findings[1]
    report.findings = [
        template.model_copy(
            deep=True,
            update={
                "id": f"finding-{index:05d}",
                "title": f"Finding {index:05d}",
                "extracted_value": f"/api/{index}",
                "risk_score": (index % 100) / 100,
                "metadata": {},
            },
        )
        for index in range(count)
    ]
    report.assets = []
    report.correlations = []
    report.clusters = []
    report.seed_urls = []
    report.compute_summary()
    projector = _projector()
    calls = {
        "replacement": 0,
        "revision": 0,
        "filter": 0,
        "sort": 0,
        "payload": 0,
        "page_item": 0,
    }
    original_replacements = projector._replacements
    original_analysis_ref = projector.analysis_ref
    original_matches = projector._matches
    original_sort = projector._sort_key
    original_payload = projector._finding_summary_payload
    original_page_item = projector._finding_summary_from_prepared

    def count_replacements(current_report: Report):
        calls["replacement"] += 1
        return original_replacements(current_report)

    def count_analysis_ref(*args, **kwargs):
        calls["revision"] += 1
        return original_analysis_ref(*args, **kwargs)

    def count_matches(*args, **kwargs):
        calls["filter"] += 1
        return original_matches(*args, **kwargs)

    def count_sort(*args, **kwargs):
        calls["sort"] += 1
        return original_sort(*args, **kwargs)

    def count_payload(*args, **kwargs):
        calls["payload"] += 1
        return original_payload(*args, **kwargs)

    def count_page_item(encoded: bytes):
        calls["page_item"] += 1
        return original_page_item(encoded)

    monkeypatch.setattr(projector, "_replacements", count_replacements)
    monkeypatch.setattr(projector, "analysis_ref", count_analysis_ref)
    monkeypatch.setattr(projector, "_matches", count_matches)
    monkeypatch.setattr(projector, "_sort_key", count_sort)
    monkeypatch.setattr(projector, "_finding_summary_payload", count_payload)
    monkeypatch.setattr(projector, "_finding_summary_from_prepared", count_page_item)

    prepared = projector.prepare_finding_query(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key="report-10k",
        principal_id="alice",
        policy_revision="policy-a",
        query=FindingQuery(sort=FindingSortKey.FINDING_ID),
    )
    assert calls == {
        "replacement": 1,
        "revision": 1,
        "filter": count,
        "sort": count,
        "payload": count,
        "page_item": 0,
    }

    observed: list[str] = []
    cursor: str | None = None
    limit = 97
    while True:
        before = calls["page_item"]
        page = projector.query_prepared_findings(prepared, limit=limit, cursor=cursor)
        decoded = calls["page_item"] - before
        assert page.returned <= decoded <= limit
        observed.extend(item.finding_id for item in page.findings)
        cursor = page.next_cursor
        if cursor is None:
            break

    assert len(observed) == len(set(observed)) == count
    assert calls["replacement"] == calls["revision"] == 1
    assert calls["filter"] == calls["sort"] == calls["payload"] == count
    assert count <= calls["page_item"] <= count + limit * (count // limit + 1)


# --- finding context + completeness ------------------------------------------------------------


def test_finding_context_links_reflect_component_availability() -> None:
    report = _report()
    projector = _projector()
    # finding 0 (secret, even index): no request_contract, has correlation
    context0 = projector.finding_context(report, report.findings[0], analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1")
    states = {link.component.value: link.state.value for link in context0.links}
    assert states["request_contract"] == "unavailable"
    assert states["correlations"] == "available"
    assert states["completeness"] == "available"
    assert states["validation"] == "not_collected"
    # finding 1 (endpoint, odd index): has request_contract
    context1 = projector.finding_context(report, report.findings[1], analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1")
    states1 = {link.component.value: link.state.value for link in context1.links}
    assert states1["request_contract"] == "available"


def test_completeness_view_is_redacted_and_status_bound() -> None:
    report = _report()
    view = _projector().completeness(report)
    assert view.status == "partial"
    assert view.issues and view.issues[0].affected_count == 3
    assert view.issues[0].stage == "unknown"
    assert view.issues[0].code == "analysis_issue"
    assert view.issues[0].reason_code == "analysis_issue"
    assert SECRET not in json.dumps(view.model_dump(mode="json"))


def test_completeness_issue_code_projection_preserves_only_exact_safe_identities() -> None:
    report = _report()
    report.completeness.issues = [
        CompletenessIssue(
            code="parse_incomplete",
            stage="parse",
            message="known",
            affected_count=1,
        ),
        CompletenessIssue(
            code="secret_canary_7f9a",
            stage="parse",
            message="unknown",
            affected_count=1,
        ),
        CompletenessIssue(
            code=r"C:\Users\alice\private\report.json",
            stage="crawl",
            message="unsafe crawl extension",
            affected_count=1,
        ),
        CompletenessIssue(
            code=f"collector_cap_external_{'a' * 64}",
            stage="crawl",
            message="external cap",
            affected_count=1,
        ),
        CompletenessIssue(
            code="parse_incomplete",
            stage="PRIVATE_STAGE_CANARY",
            message="unknown stage",
            retryable=True,
            affected_count=1,
        ),
    ]
    view = _projector().completeness(report)
    assert tuple(issue.code.value for issue in view.issues) == (
        "parse_incomplete",
        "analysis_issue",
        "collector_telemetry",
        "external_collector_cap",
        "parse_incomplete",
    )
    assert tuple(issue.stage.value for issue in view.issues) == (
        "parse",
        "parse",
        "crawl",
        "crawl",
        "unknown",
    )
    assert tuple(issue.reason_code.value for issue in view.issues) == (
        "analysis_issue",
        "analysis_issue",
        "analysis_issue",
        "analysis_issue",
        "retryable",
    )
    payload = view.model_dump_json()
    assert "secret_canary_7f9a" not in payload
    assert "Users" not in payload
    assert "PRIVATE_STAGE_CANARY" not in payload
    assert "collector_cap_external_" not in payload


@pytest.mark.parametrize(
    ("reason", "code", "state", "reason_code"),
    (
        (
            "persistence_failed",
            "report_persistence_failed",
            "unavailable",
            "retryable",
        ),
        (
            "mcp_publication_unavailable",
            "report_mcp_publication_unavailable",
            "failed",
            "analysis_issue",
        ),
    ),
)
def test_completeness_preserves_closed_publication_loss(
    reason: Literal["persistence_failed", "mcp_publication_unavailable"],
    code: str,
    state: str,
    reason_code: str,
) -> None:
    report = _report()
    report.completeness = AnalysisCompleteness(status=CompletenessStatus.COMPLETE)
    mark_report_presentation_only(report, reason=reason)

    issue = _projector().completeness(report).issues[0]

    assert issue.code.value == code
    assert issue.stage.value == "report"
    assert issue.state.value == state
    assert issue.reason_code.value == reason_code
    assert issue.affected_count == 1
    assert issue.telemetry is None


def test_completeness_view_projects_closed_loss_telemetry() -> None:
    report = _report()
    report.completeness.issues[0].code = "correlation_graph_truncated"
    report.completeness.issues[0].stage = "correlate"
    report.completeness.issues[0].details = {
        "event_count": 2,
        "failure_count": 1,
        "discovered": 21,
        "retained": 20,
        "dropped": 1,
        "resumable_frontier": False,
        "status_codes": [302, 403],
        "truncated_candidates": 3,
        "truncated_candidates_lower_bound": 4,
        "truncated_candidates_unknown": 1,
        "truncated": True,
        "capped_passes": {
            "_add_import_edges": 4,
            "PRIVATE_PASS_CANARY": 99,
        },
        "authorization": SECRET,
    }

    issue = _projector().completeness(report).issues[0]

    assert issue.telemetry is not None
    assert issue.telemetry.model_dump(mode="python") == {
        "event_count": 2,
        "failure_count": 1,
        "discovered": 21,
        "retained": 20,
        "dropped": 1,
        "request_limit": None,
        "websocket_limit": None,
        "resumable_frontier": False,
        "truncated": True,
        "status_codes": (302, 403),
        "status_codes_truncated": False,
        "truncated_candidates": 3,
        "truncated_candidates_lower_bound": 4,
        "truncated_candidates_unknown": 1,
        "capped_passes": (
            {
                "pass_name": "_add_import_edges",
                "dropped_lower_bound": 4,
            },
        ),
    }
    assert SECRET not in issue.model_dump_json()
    assert "PRIVATE_PASS_CANARY" not in issue.model_dump_json()


def test_privileged_projection_bounds_near_match_status_codes_without_mutation() -> None:
    status_limit = 4096
    report = _report()
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[
            CompletenessIssue(
                code="CUSTOM_STATUS_CODES_NEAR_MATCH",
                stage="crawl",
                message="Unrelated extension completeness contract",
                affected_count=1,
                details={"status_codes": list(range(status_limit * 2))},
            )
        ],
    )
    before = report.model_dump(mode="python")

    issue = _projector().completeness(report).issues[0]

    assert issue.telemetry is not None
    assert issue.telemetry.status_codes == tuple(range(status_limit))
    assert issue.telemetry.status_codes_truncated is True
    assert report.model_dump(mode="python") == before


def test_privileged_projection_preserves_closed_runtime_observation_loss() -> None:
    report = _report()
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[
            CompletenessIssue(
                code="headless_runtime_observation_limit",
                stage="crawl",
                message="Runtime request observations exceeded the bounded retention limit",
                affected_count=3,
                details={
                    "request_limit": 4096,
                    "websocket_limit": 4096,
                    "truncated": True,
                },
            )
        ],
    )

    issue = _projector().completeness(report).issues[0]

    assert issue.code.value == "headless_runtime_observation_limit"
    assert issue.telemetry is not None
    assert issue.telemetry.request_limit == 4096
    assert issue.telemetry.websocket_limit == 4096
    assert issue.telemetry.truncated is True
    assert issue.state.value == "failed"


def test_privileged_projection_rejects_forged_runtime_observation_loss() -> None:
    report = _report()
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[
            CompletenessIssue(
                code="headless_runtime_observation_limit",
                stage="crawl",
                message="Runtime request observations exceeded the bounded retention limit",
                retryable=True,
                affected_count=0,
                details={
                    "request_limit": 1,
                    "websocket_limit": 4096,
                    "truncated": False,
                    "private_runtime_canary": "wss://private.example/socket",
                },
            )
        ],
    )

    issue = _projector().completeness(report).issues[0]

    assert issue.code.value == "collector_telemetry_invalid"
    assert issue.state.value == "failed"
    assert issue.reason_code.value == "analysis_issue"
    assert issue.affected_count == 1
    assert issue.telemetry is None
    assert "private.example" not in issue.model_dump_json()


def test_finding_summary_noise_flags_and_risk_scale() -> None:
    report = _report()
    projector = _projector()
    page = projector.query_findings(report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1", principal_id="alice", query=FindingQuery(sort=FindingSortKey.FINDING_ID), limit=100)
    by_index = {s.finding_id: s for s in page.findings}
    # exactly one confirmed (finding 0) and one likely-fp/noise (finding 5) exist
    assert sum(1 for s in by_index.values() if s.confirmed) == 1
    assert sum(1 for s in by_index.values() if s.likely_false_positive) == 1
    assert any(s.is_noise for s in by_index.values())
    assert all(s.risk_score_permille is not None and s.risk_score_permille >= 0 for s in by_index.values())


@pytest.mark.parametrize("scheme", ["mongodb", "postgres", "redis", "amqp", "ftp"])
def test_non_http_connection_string_userinfo_is_redacted(scheme: str) -> None:
    """Regression: a non-http URI's credentials must not leak via a projected free-text field."""
    report = _report()
    connection = f"{scheme}://admin:S3cr3tP@ssw0rd@db.prod.internal/app"
    endpoint = report.findings[1]  # an ENDPOINT finding, not a SECRET-category finding
    endpoint.category = Category.ENDPOINT
    endpoint.extracted_value = "/api/x"  # so the connection string is NOT a detected secret
    endpoint.title = f"DB target {connection}"
    endpoint.value_type = connection
    endpoint.tags = [connection, "endpoint"]
    projector = _projector()
    page = projector.query_findings(
        report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1",
        principal_id="alice", limit=100,
    )
    blob = json.dumps(page.model_dump(mode="json"))
    assert "S3cr3tP@ssw0rd" not in blob
    assert "admin:S3cr3t" not in blob and "admin:" not in blob


def test_revision_binds_risk_score_and_emitted_value_type() -> None:
    """Regression: risk_score (RISK-sort key) and value_type must invalidate a bound cursor."""
    projector = _projector()
    report = _report()

    def revision() -> str:
        return projector.analysis_ref(
            report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1"
        ).analysis_revision

    base = revision()
    report.findings[0].risk_score += 1.0  # same tier band, different score
    assert revision() != base
    after_risk = revision()
    report.findings[0].value_type = "changed-value-type"
    assert revision() != after_risk


def test_cursor_is_stale_after_a_risk_score_reorder() -> None:
    projector = _projector()
    report = _report()
    cursor = _first_cursor(projector, report)
    report.findings[0].risk_score += 5.0  # would reorder a RISK sort; now revision-bound
    with pytest.raises(PrivilegedProjectionError):
        projector.query_findings(
            report, analysis_kind=AnalysisKind.LOCAL, raw_analysis_key="report-1",
            principal_id="alice", limit=2, cursor=cursor,
        )


def test_projector_rejects_short_signing_key() -> None:
    with pytest.raises(ValueError, match="at least 32 bytes"):
        PrivilegedAnalysisProjector(b"short")
