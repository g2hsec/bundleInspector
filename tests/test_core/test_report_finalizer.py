from __future__ import annotations

from bundleInspector.core.report_context import dashboard_analysis_ref, dashboard_finding_ref
from bundleInspector.core.report_finalizer import (
    BUILTIN_COLLECTOR_CAP_CODES,
    FINALIZATION_REVISION,
    REPORT_MCP_PUBLICATION_UNAVAILABLE_CODE,
    REPORT_MCP_PUBLICATION_UNAVAILABLE_MESSAGE,
    REPORT_PERSISTENCE_FAILED_CODE,
    REPORT_PERSISTENCE_FAILED_MESSAGE,
    finalize_report,
    finalize_report_for_output,
    is_canonical_report,
    mark_report_presentation_only,
    normalize_report_completeness_issues,
)
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    DashboardAnalysisJoinContext,
    DashboardFindingJoinContext,
    Evidence,
    Finding,
    Report,
    RiskTier,
    Severity,
)


def _vendor_secret() -> Finding:
    return Finding(
        rule_id="secret",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        title="Library token alphabet",
        evidence=Evidence(
            file_url="https://cdn.example/jquery.min.js",
            file_hash="a" * 64,
            line=1,
            snippet="const alphabet = 'not-a-real-secret';",
        ),
        extracted_value="not-a-real-secret",
        value_type="generic_secret",
    )


def _contextless_entropy(*, confirmed: bool = False) -> Finding:
    metadata: dict[str, object] = {"downgrade_reason": "no_secret_context"}
    if confirmed:
        metadata["confirmed"] = True
    return Finding(
        rule_id="secret-detector",
        category=Category.SECRET,
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        title="Potential hardcoded secret",
        evidence=Evidence(
            file_url="https://app.example/static/app.js",
            file_hash="b" * 64,
            line=1,
            snippet="const candidate = '[redacted]';",
        ),
        extracted_value="synthetic-contextless-candidate",
        value_type="potential_secret",
        risk_tier=RiskTier.P1,
        risk_score=7.5,
        tags=["secret", "entropy", "entropy-no-context"],
        metadata=metadata,
    )


def test_runtime_observation_limit_is_a_closed_builtin_collector_cap() -> None:
    assert "headless_runtime_observation_limit" in BUILTIN_COLLECTOR_CAP_CODES


def test_runtime_observation_limit_rejects_every_nonproducer_shape() -> None:
    valid = {
        "code": "headless_runtime_observation_limit",
        "stage": "crawl",
        "message": "Runtime request observations exceeded the bounded retention limit",
        "retryable": False,
        "affected_count": 1,
        "details": {
            "request_limit": 4096,
            "websocket_limit": 4096,
            "truncated": True,
        },
    }
    mutations = (
        {"stage": "parse"},
        {"message": "target-derived private diagnostic"},
        {"retryable": True},
        {"affected_count": 0},
        {"affected_count": 1 << 63},
        {"details": {"request_limit": 1, "websocket_limit": 4096, "truncated": True}},
        {"details": {"request_limit": 4096, "websocket_limit": 1, "truncated": True}},
        {"details": {"request_limit": 4096, "websocket_limit": 4096, "truncated": False}},
        {
            "details": {
                "request_limit": 4096,
                "websocket_limit": 4096,
                "truncated": True,
                "private_runtime_canary": "https://private.example/api",
            }
        },
    )

    for mutation in mutations:
        raw = valid | mutation
        issue = CompletenessIssue(**raw)
        normalized = normalize_report_completeness_issues([issue])

        assert len(normalized) == 1
        assert normalized[0].model_dump(mode="python") == {
            "code": "collector_telemetry_invalid",
            "stage": "crawl",
            "message": "Collector telemetry did not match its declared contract",
            "retryable": False,
            "affected_count": 1,
            "details": {},
        }


def test_finalizer_is_idempotent_and_additive_only() -> None:
    finding = _vendor_secret()
    report = Report(job_id="job", findings=[finding])
    original_id = finding.id

    first = finalize_report(report)
    first_dump = report.model_dump(mode="json")
    second = finalize_report(report)

    assert first == second
    assert report.model_dump(mode="json") == first_dump
    assert report.findings[0].id == original_id
    assert report.findings[0].metadata["third_party_file"] == "jquery"
    assert report.findings[0].metadata["likely_fp"] is True
    assert is_canonical_report(report)
    assert report.config["report_finalization"]["revision"] == FINALIZATION_REVISION
    assert dashboard_analysis_ref(report) is not None
    assert dashboard_finding_ref(report, finding) is not None


def test_finalizer_never_changes_collection_membership_or_summary() -> None:
    report = Report(job_id="job", findings=[_vendor_secret()])
    before = (
        tuple(item.id for item in report.findings),
        tuple(item.id for item in report.assets),
        tuple(item.id for item in report.correlations),
        tuple(item.id for item in report.clusters),
        report.summary.model_dump(),
    )

    finalize_report(report)

    after = (
        tuple(item.id for item in report.findings),
        tuple(item.id for item in report.assets),
        tuple(item.id for item in report.correlations),
        tuple(item.id for item in report.clusters),
        report.summary.model_dump(),
    )
    assert after == before


def test_finalizer_marks_contextless_entropy_as_effective_noise_without_dropping_it() -> None:
    finding = _contextless_entropy()
    report = Report(job_id="contextless-entropy", findings=[finding])
    original_id = finding.id

    finalize_report(report)

    assert len(report.findings) == 1
    assert report.findings[0].id == original_id
    assert finding.severity == Severity.MEDIUM
    assert finding.risk_tier == RiskTier.P1
    assert finding.risk_score == 7.5
    assert finding.metadata["likely_fp"] is True
    assert finding.metadata["fp_reason_code"] == "contextless_entropy"
    assert finding.metadata["fp_reason"] == "high-entropy string without credential context"
    assert finding.metadata["effective_noise"] is True
    assert finding.metadata["effective_severity"] == "info"
    assert finding.metadata["effective_risk_score"] == 0.0
    assert finding.metadata["effective_risk_tier"] == RiskTier.P3.value


def test_finalizer_never_marks_confirmed_contextless_entropy_as_noise() -> None:
    finding = _contextless_entropy(confirmed=True)
    report = Report(job_id="confirmed-contextless-entropy", findings=[finding])

    finalize_report(report)

    assert len(report.findings) == 1
    assert "likely_fp" not in finding.metadata
    assert "fp_reason_code" not in finding.metadata
    assert "fp_reason" not in finding.metadata
    assert finding.metadata["effective_noise"] is False
    assert finding.metadata["effective_severity"] == Severity.MEDIUM.value
    assert finding.metadata["effective_risk_score"] == 7.5
    assert finding.metadata["effective_risk_tier"] == RiskTier.P1.value


def test_finalizer_recomputes_stale_classifier_metadata_for_first_party_file() -> None:
    finding = _vendor_secret()
    finding.evidence.file_url = "https://app.example/app/lib/auth.js"
    finding.metadata = {
        "third_party_file": "vendor-dir",
        "likely_fp": True,
        "fp_reason": "legacy directory-only vendor classification",
        "fp_reason_code": "stale-classifier-code",
    }
    report = Report(
        job_id="job",
        findings=[finding],
        config={
            "report_finalization": {
                "state": "canonical",
                "revision": "canonical-post-analysis-annotations-v2",
            }
        },
    )

    assert not is_canonical_report(report)
    result = finalize_report(report)

    assert result.vendor_findings == 0
    assert result.likely_false_positives == 0
    assert "third_party_file" not in finding.metadata
    assert "likely_fp" not in finding.metadata
    assert "fp_reason" not in finding.metadata
    assert "fp_reason_code" not in finding.metadata
    assert finding.metadata["effective_noise"] is False
    assert is_canonical_report(report)


def test_no_provision_finalization_is_honest_for_nonpersisted_legacy_conversion() -> None:
    report = Report(
        id="legacy-convert-report",
        job_id="legacy-convert-job",
        findings=[_vendor_secret()],
    )

    first = finalize_report(report, provision_join_context=False)
    first_dump = report.model_dump(mode="json")
    second = finalize_report(report, provision_join_context=False)

    assert first == second
    assert report.model_dump(mode="json") == first_dump
    assert dashboard_analysis_ref(report) is None
    assert dashboard_finding_ref(report, report.findings[0]) is None
    assert report.config["report_finalization"]["state"] == "presentation_only"
    assert not is_canonical_report(report)


def test_no_provision_finalization_discards_untrusted_injected_join_context() -> None:
    finding = _vendor_secret()
    finding.dashboard_join_context = DashboardFindingJoinContext(
        analysis_context_id=f"dashboard-context-{'a' * 32}",
        finding_ref=f"dashboard-finding-{'b' * 32}",
        finding_id=finding.id,
    )
    report = Report(
        id="external-convert-report",
        job_id="external-convert-job",
        findings=[finding],
        dashboard_join_context=DashboardAnalysisJoinContext(
            context_id=f"dashboard-context-{'a' * 32}",
            analysis_ref=f"dashboard-analysis-{'c' * 32}",
            report_id="external-convert-report",
            job_id="external-convert-job",
        ),
    )
    assert dashboard_analysis_ref(report) == f"dashboard-analysis-{'c' * 32}"
    assert dashboard_finding_ref(report, finding) == f"dashboard-finding-{'b' * 32}"

    finalize_report(report, provision_join_context=False)

    assert report.dashboard_join_context is None
    assert finding.dashboard_join_context is None
    assert dashboard_analysis_ref(report) is None
    assert dashboard_finding_ref(report, finding) is None
    assert report.config["report_finalization"]["state"] == "presentation_only"
    assert not is_canonical_report(report)


def test_publication_loss_deprovisions_refs_and_is_idempotent() -> None:
    report = Report(job_id="publication-loss", findings=[_vendor_secret()])
    finalize_report(report)
    assert is_canonical_report(report)

    first = mark_report_presentation_only(report, reason="persistence_failed")
    second = mark_report_presentation_only(report, reason="persistence_failed")

    assert first == second
    assert not is_canonical_report(report)
    assert dashboard_analysis_ref(report) is None
    assert dashboard_finding_ref(report, report.findings[0]) is None
    assert report.completeness.status is CompletenessStatus.PARTIAL
    assert [issue.model_dump(mode="python") for issue in report.completeness.issues] == [
        {
            "code": REPORT_PERSISTENCE_FAILED_CODE,
            "stage": "report",
            "message": REPORT_PERSISTENCE_FAILED_MESSAGE,
            "retryable": True,
            "affected_count": 1,
            "details": {},
        }
    ]


def test_ownerless_publication_loss_replaces_failure_without_claiming_retryability() -> None:
    report = Report(job_id="ownerless-publication", findings=[_vendor_secret()])
    mark_report_presentation_only(report, reason="persistence_failed")

    mark_report_presentation_only(report, reason="mcp_publication_unavailable")

    assert report.completeness.status is CompletenessStatus.PARTIAL
    assert [issue.model_dump(mode="python") for issue in report.completeness.issues] == [
        {
            "code": REPORT_MCP_PUBLICATION_UNAVAILABLE_CODE,
            "stage": "report",
            "message": REPORT_MCP_PUBLICATION_UNAVAILABLE_MESSAGE,
            "retryable": False,
            "affected_count": 1,
            "details": {},
        }
    ]
    assert dashboard_analysis_ref(report) is None
    assert dashboard_finding_ref(report, report.findings[0]) is None


def test_output_finalization_preserves_only_preexisting_canonical_authority() -> None:
    canonical = Report(job_id="persisted", findings=[_vendor_secret()])
    finalize_report(canonical)
    expected_analysis_ref = dashboard_analysis_ref(canonical)
    expected_finding_ref = dashboard_finding_ref(canonical, canonical.findings[0])

    finalize_report_for_output(canonical)

    assert is_canonical_report(canonical)
    assert dashboard_analysis_ref(canonical) == expected_analysis_ref
    assert dashboard_finding_ref(canonical, canonical.findings[0]) == expected_finding_ref

    presentation_only = Report(job_id="not-persisted", findings=[_vendor_secret()])
    finalize_report_for_output(presentation_only)

    assert not is_canonical_report(presentation_only)
    assert dashboard_analysis_ref(presentation_only) is None
    assert dashboard_finding_ref(presentation_only, presentation_only.findings[0]) is None


def test_v3_or_context_missing_marker_is_not_canonical_until_persistable_migration() -> None:
    report = Report(
        id="legacy-marker-report",
        job_id="legacy-marker-job",
        findings=[_vendor_secret()],
        config={
            "report_finalization": {
                "state": "canonical",
                "revision": "canonical-post-analysis-annotations-v3",
            }
        },
    )
    assert not is_canonical_report(report)

    finalize_report(report)

    assert is_canonical_report(report)
    assert report.config["report_finalization"] == {
        "state": "canonical",
        "revision": FINALIZATION_REVISION,
    }


def test_finalizer_canonicalizes_collector_telemetry_without_losing_counts() -> None:
    old_message = (
        "Crawl phase 'static' lost coverage because a request was terminally rejected"
    )
    current_message = (
        "Crawl phase 'static' lost coverage because one or more requests "
        "were terminally rejected"
    )
    cap_message = "Crawl phase 'static' reached a deterministic collection cap"
    private_terminal_codes = (
        "PRIVATE_OLD_TERMINAL_A_7F12",
        "PRIVATE_OLD_TERMINAL_B_84C9",
        "PRIVATE_CURRENT_TERMINAL_C_4A6E",
    )
    private_reasons = (
        "PRIVATE_OLD_REASON_A_1C23",
        "PRIVATE_OLD_REASON_B_5D67",
    )
    private_cap_codes = (
        f"collector_cap_external_{'a' * 64}",
        f"collector_cap_external_{'b' * 64}",
        "PRIVATE_RAW_EXTENSION_CAP_9E30",
    )
    report = Report(
        job_id="collector-canonicalization",
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[
                CompletenessIssue(
                    code=private_terminal_codes[0],
                    stage="crawl",
                    message=old_message,
                    affected_count=1,
                    details={"phase": "static", "reason": private_reasons[0]},
                ),
                CompletenessIssue(
                    code=private_terminal_codes[1],
                    stage="crawl",
                    message=old_message,
                    affected_count=1,
                    details={"phase": "static", "reason": private_reasons[1]},
                ),
                CompletenessIssue(
                    code=private_terminal_codes[2],
                    stage="crawl",
                    message=current_message,
                    affected_count=2,
                    details={
                        "phase": "static",
                        "failure_count": 2,
                        "status_codes": [403],
                    },
                ),
                CompletenessIssue(
                    code="static_http_terminal",
                    stage="crawl",
                    message=old_message,
                    affected_count=1,
                    details={"phase": "static", "reason": "HTTP 451"},
                ),
                *[
                    CompletenessIssue(
                        code=code,
                        stage="crawl",
                        message=cap_message,
                        affected_count=count,
                        details={
                            "phase": "static",
                            "event_count": 1,
                            "discovered": count,
                            "retained": 0,
                            "dropped": count,
                            "resumable_frontier": False,
                            "recovery_class": "permanent_loss",
                            "_collector_cap_code_version": 1,
                        },
                    )
                    for code, count in zip(
                        private_cap_codes,
                        (1, 2, 3),
                        strict=True,
                    )
                ],
                CompletenessIssue(
                    code="CUSTOM_SINGULAR_COUNT_NEAR_MATCH",
                    stage="crawl",
                    message=old_message,
                    affected_count=2,
                    details={
                        "phase": "static",
                        "reason": "CUSTOM_COUNT_REASON_MUST_SURVIVE",
                    },
                ),
                CompletenessIssue(
                    code="CUSTOM_NEAR_MATCH_MUST_SURVIVE",
                    stage="crawl",
                    message="Different terminal contract",
                    affected_count=1,
                    details={
                        "phase": "static",
                        "reason": "CUSTOM_REASON_MUST_SURVIVE",
                    },
                ),
            ],
        ),
    )

    first = finalize_report(report)
    first_dump = report.model_dump(mode="json")
    second = finalize_report(report)

    assert first == second
    assert report.model_dump(mode="json") == first_dump
    generic_terminal = next(
        issue
        for issue in report.completeness.issues
        if issue.code == "collector_telemetry"
    )
    assert generic_terminal.message == current_message
    assert generic_terminal.affected_count == 4
    assert generic_terminal.details == {
        "phase": "static",
        "failure_count": 4,
        "status_codes": [403],
    }
    builtin_terminal = next(
        issue
        for issue in report.completeness.issues
        if issue.code == "static_http_terminal"
    )
    assert builtin_terminal.message == current_message
    assert builtin_terminal.details == {
        "phase": "static",
        "failure_count": 1,
        "status_codes": [],
    }
    generic_cap = next(
        issue
        for issue in report.completeness.issues
        if issue.code == "external_collector_cap"
    )
    assert generic_cap.affected_count == 6
    assert generic_cap.details["event_count"] == 3
    assert generic_cap.details["discovered"] == 6
    assert generic_cap.details["retained"] == 0
    assert generic_cap.details["dropped"] == 6
    assert "_collector_cap_code_version" not in generic_cap.details
    near_match = next(
        issue
        for issue in report.completeness.issues
        if issue.code == "CUSTOM_NEAR_MATCH_MUST_SURVIVE"
    )
    assert near_match.details["reason"] == "CUSTOM_REASON_MUST_SURVIVE"
    singular_count_near_match = next(
        issue
        for issue in report.completeness.issues
        if issue.code == "CUSTOM_SINGULAR_COUNT_NEAR_MATCH"
    )
    assert singular_count_near_match.details["reason"] == (
        "CUSTOM_COUNT_REASON_MUST_SURVIVE"
    )

    serialized = report.model_dump_json()
    for value in (*private_terminal_codes, *private_reasons, *private_cap_codes):
        assert value not in serialized


def test_terminal_status_fan_in_stays_bounded_and_idempotent() -> None:
    status_limit = 4096
    message = (
        "Crawl phase 'static' lost coverage because one or more requests "
        "were terminally rejected"
    )
    report = Report(
        job_id="terminal-status-fan-in",
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[
                CompletenessIssue(
                    code=f"PRIVATE_STATUS_BATCH_{batch}_7D3A",
                    stage="crawl",
                    message=message,
                    affected_count=1,
                    details={
                        "phase": "static",
                        "failure_count": 1,
                        "status_codes": list(
                            range(batch * status_limit, (batch + 1) * status_limit)
                        ),
                    },
                )
                for batch in range(2)
            ],
        ),
    )

    finalize_report(report)
    first_dump = report.model_dump(mode="json")
    issue = next(
        item
        for item in report.completeness.issues
        if item.code == "collector_telemetry"
    )

    assert issue.affected_count == 2
    assert issue.details["failure_count"] == 2
    assert len(issue.details["status_codes"]) <= status_limit
    assert issue.details["status_codes"] == sorted(set(issue.details["status_codes"]))

    finalize_report(report)
    assert report.model_dump(mode="json") == first_dump


def test_cap_fan_in_preserves_bounded_arithmetic_invariants_and_idempotence() -> None:
    maximum = (1 << 63) - 1
    message = "Crawl phase 'static' reached a deterministic collection cap"
    report = Report(
        job_id="collector-cap-saturation",
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[
                CompletenessIssue(
                    code=f"collector_cap_external_{'a' * 64}",
                    stage="crawl",
                    message=message,
                    affected_count=1,
                    details={
                        "phase": "static",
                        "event_count": 1,
                        "discovered": maximum,
                        "retained": maximum - 1,
                        "dropped": 1,
                        "resumable_frontier": False,
                        "recovery_class": "permanent_loss",
                        "_collector_cap_code_version": 1,
                    },
                ),
                CompletenessIssue(
                    code=f"collector_cap_external_{'b' * 64}",
                    stage="crawl",
                    message=message,
                    affected_count=maximum - 1,
                    details={
                        "phase": "static",
                        "event_count": 1,
                        "discovered": maximum,
                        "retained": 1,
                        "dropped": maximum - 1,
                        "resumable_frontier": False,
                        "recovery_class": "permanent_loss",
                        "_collector_cap_code_version": 1,
                    },
                ),
            ],
        ),
    )

    finalize_report(report)
    first_dump = report.model_dump(mode="json")
    issue = next(
        item
        for item in report.completeness.issues
        if item.code == "external_collector_cap"
    )
    details = issue.details

    assert issue.affected_count == details["dropped"] == maximum
    assert details["retained"] + details["dropped"] <= details["discovered"]
    assert all(
        0 <= details[name] <= maximum
        for name in ("event_count", "discovered", "retained", "dropped")
    )

    finalize_report(report)
    assert report.model_dump(mode="json") == first_dump


def test_non_cap_custom_issue_preserves_cap_marker_like_detail() -> None:
    issue = CompletenessIssue(
        code="CUSTOM_CAP_MARKER_NEAR_MATCH",
        stage="crawl",
        message="Unrelated custom completeness contract",
        affected_count=1,
        details={
            "_collector_cap_code_version": 1,
            "private_extension_contract": "must-survive",
        },
    )
    report = Report(
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[issue],
        )
    )
    expected = issue.model_dump(mode="python")

    finalize_report(report)
    first_dump = report.model_dump(mode="json")

    assert report.completeness.issues[0].model_dump(mode="python") == expected
    finalize_report(report)
    assert report.model_dump(mode="json") == first_dump


def test_cap_optional_truncation_shape_is_exact_and_near_matches_survive() -> None:
    message = "Crawl phase 'static' reached a deterministic collection cap"

    def cap_issue(
        code: str,
        optional: dict[str, object],
        *,
        retryable: bool = False,
    ) -> CompletenessIssue:
        return CompletenessIssue(
            code=code,
            stage="crawl",
            message=message,
            retryable=retryable,
            affected_count=4,
            details={
                "phase": "static",
                "event_count": 1,
                "discovered": 6,
                "retained": 2,
                "dropped": 4,
                "resumable_frontier": retryable,
                "recovery_class": (
                    "retryable_frontier" if retryable else "permanent_loss"
                ),
                "_collector_cap_code_version": 1,
                **optional,
            },
        )

    valid = (
        cap_issue("PRIVATE_PLAIN_CAP_52D8", {}),
        cap_issue(
            "PRIVATE_TRUNCATED_CAP_91A6",
            {
                "truncated": True,
                "truncated_candidates_lower_bound": 4,
                "truncated_candidates_unknown": 1,
            },
        ),
        cap_issue("PRIVATE_RETRYABLE_CAP_8F20", {}, retryable=True),
    )
    valid_output = [
        normalize_report_completeness_issues([issue])[0]
        for issue in valid
    ]

    assert [issue.code for issue in valid_output] == [
        "external_collector_cap",
        "external_collector_cap",
        "external_collector_cap",
    ]
    assert all(
        "_collector_cap_code_version" not in issue.details
        for issue in valid_output
    )
    assert all(
        normalize_report_completeness_issues([issue]) == [issue]
        for issue in valid_output
    )

    invalid_specs = (
        ({"truncated": False}, False),
        ({"truncated": True}, False),
        (
            {
                "truncated_candidates_lower_bound": 4,
                "truncated_candidates_unknown": 1,
            },
            False,
        ),
        (
            {"truncated": True, "truncated_candidates_lower_bound": 4},
            False,
        ),
        (
            {"truncated": True, "truncated_candidates_unknown": 1},
            False,
        ),
        (
            {
                "truncated": True,
                "truncated_candidates_lower_bound": 3,
                "truncated_candidates_unknown": 1,
            },
            False,
        ),
        (
            {
                "truncated": True,
                "truncated_candidates_lower_bound": 4,
                "truncated_candidates_unknown": 0,
            },
            False,
        ),
        (
            {
                "truncated": True,
                "truncated_candidates_lower_bound": 4,
                "truncated_candidates_unknown": 1,
            },
            True,
        ),
    )
    invalid = [
        cap_issue(
            f"CUSTOM_CAP_OPTIONAL_NEAR_MATCH_{index}",
            optional,
            retryable=retryable,
        )
        for index, (optional, retryable) in enumerate(invalid_specs)
    ]
    expected_invalid = [issue.model_dump(mode="python") for issue in invalid]

    invalid_output = normalize_report_completeness_issues(invalid)

    assert [
        issue.model_dump(mode="python") for issue in invalid_output
    ] == expected_invalid
    assert normalize_report_completeness_issues(invalid_output) == invalid_output


def test_cap_truncation_fan_in_preserves_total_lower_bound_and_order() -> None:
    message = "Crawl phase 'static' reached a deterministic collection cap"
    plain = CompletenessIssue(
        code=f"collector_cap_external_{'4' * 64}",
        stage="crawl",
        message=message,
        affected_count=4,
        details={
            "phase": "static",
            "event_count": 1,
            "discovered": 6,
            "retained": 2,
            "dropped": 4,
            "resumable_frontier": False,
            "recovery_class": "permanent_loss",
            "_collector_cap_code_version": 1,
        },
    )
    truncated = CompletenessIssue(
        code=f"collector_cap_external_{'5' * 64}",
        stage="crawl",
        message=message,
        affected_count=4,
        details={
            "phase": "static",
            "event_count": 1,
            "discovered": 6,
            "retained": 2,
            "dropped": 4,
            "resumable_frontier": False,
            "recovery_class": "permanent_loss",
            "_collector_cap_code_version": 1,
            "truncated": True,
            "truncated_candidates_lower_bound": 4,
            "truncated_candidates_unknown": 1,
        },
    )
    inputs = (plain, truncated)
    before = [issue.model_dump(mode="python") for issue in inputs]
    outputs: list[dict[str, object]] = []

    for ordered in (inputs, tuple(reversed(inputs))):
        normalized = normalize_report_completeness_issues(ordered)

        assert len(normalized) == 1
        issue = normalized[0]
        assert issue.code == "external_collector_cap"
        assert issue.affected_count == issue.details["dropped"] == 8
        assert issue.details["event_count"] == 2
        assert issue.details["discovered"] == 12
        assert issue.details["retained"] == 4
        assert issue.details["truncated"] is True
        assert issue.details["truncated_candidates_lower_bound"] == 4
        assert issue.details["truncated_candidates_unknown"] == 1
        assert normalize_report_completeness_issues(normalized) == normalized
        outputs.append(issue.model_dump(mode="python"))

    assert outputs[0] == outputs[1]
    assert [issue.model_dump(mode="python") for issue in inputs] == before


def test_journal_finalization_matches_native_annotations_join_repair_and_summary(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    import bundleInspector.core.report_context as context_module
    from bundleInspector.core.journal_report import finalize_journal_report
    from bundleInspector.storage.analysis_finding_journal import (
        AnalysisFindingJournal,
        JournalFindings,
    )
    from bundleInspector.storage.models import (
        Cluster,
        Correlation,
        EdgeType,
        FindingSourceProtectionInterval,
        JSAsset,
    )

    vendor, entropy, confirmed = _vendor_secret(), _contextless_entropy(), _contextless_entropy(confirmed=True)
    download = Finding(
        id="download", rule_id="endpoint", category=Category.ENDPOINT,
        severity=Severity.MEDIUM, confidence=Confidence.HIGH, title="Download",
        evidence=Evidence(file_url="https://app.example/app.js", file_hash="c" * 64, line=2,
                          snippet='fetch("/fileDownload?fileName=private.pdf")'),
        extracted_value="/fileDownload?fileName=private.pdf", value_type="api_endpoint",
        source_protection_intervals=(FindingSourceProtectionInterval(
            file_hash="c" * 64, codepoint_start=1, codepoint_end=4,
        ),),
    )
    original = Report(
        id="journal-report", job_id="journal-job", findings=[vendor, entropy, download, confirmed],
        assets=[JSAsset(url="https://app.example/app.js", content_hash="c" * 64)],
        correlations=[Correlation(
            edge_type=EdgeType.CONFIG, source_finding_id=vendor.id, target_finding_id=download.id,
            confidence=Confidence.MEDIUM, reasoning="Fixture relation",
        )],
        clusters=[Cluster(id="fixture", name="Fixture", finding_ids=[download.id])],
        dashboard_join_context=DashboardAnalysisJoinContext(
            context_id="dashboard-context-" + "a" * 32,
            analysis_ref="dashboard-analysis-" + "b" * 32,
            report_id="journal-report", job_id="journal-job",
        ),
    )
    for finding in (vendor, entropy):
        finding.dashboard_join_context = DashboardFindingJoinContext(
            analysis_context_id=original.dashboard_join_context.context_id,
            finding_ref="dashboard-finding-" + "c" * 32, finding_id=finding.id,
        )
    download.dashboard_join_context = DashboardFindingJoinContext(
        analysis_context_id="dashboard-context-" + "f" * 32,
        finding_ref="dashboard-finding-" + "d" * 32, finding_id="stale-download",
    )
    expected = original.model_copy(deep=True)
    header = original.model_copy(deep=True, update={"findings": []})
    journal = AnalysisFindingJournal(tmp_path / "rows", job_id="journal-job", cipher=AESGCM(bytes(range(32))))
    source = JournalFindings(journal)
    source.extend(original.findings)
    original_blocks = source.blocks

    def reset_draws():
        suffixes = iter(("d", "d", "c", "e", "e", "f"))
        drawn = []

        def token_hex(length):
            assert length == 16
            suffix = next(suffixes) * 32
            drawn.append(suffix)
            return suffix

        # Replace only this module's provider; journal generation entropy stays native.
        monkeypatch.setattr(context_module, "secrets", SimpleNamespace(token_hex=token_hex))
        return drawn

    native_draws = reset_draws()
    expected_result = finalize_report(expected)
    expected.compute_summary()
    streamed_draws = reset_draws()
    result, finalized = finalize_journal_report(header, source)
    rows = list(finalized)

    assert result == expected_result
    assert streamed_draws == native_draws == [value * 32 for value in ("d", "d", "c", "e", "e", "f")]
    assert rows == expected.findings
    assert rows[2].source_protection_intervals == download.source_protection_intervals
    assert header.dashboard_join_context == expected.dashboard_join_context
    assert header.model_dump() == expected.model_copy(update={"findings": []}).model_dump()
    assert not header.findings and source.blocks == original_blocks
    assert list(source) == original.findings

    def unexpected_draw(_length):
        raise AssertionError("idempotent finalization must preserve every join reference")

    monkeypatch.setattr(context_module, "secrets", SimpleNamespace(token_hex=unexpected_draw))
    first_header = header.model_dump()
    again, replay = finalize_journal_report(header, finalized)
    assert again == result and list(replay) == rows
    assert header.model_dump() == first_header and not header.findings

    # Presentation conversion strips both header and row authority without allocating it.
    presentation = expected.model_copy(deep=True)
    presentation_result = finalize_report(presentation, provision_join_context=False)
    presentation.compute_summary()
    stripped_result, stripped = finalize_journal_report(header, replay, provision_join_context=False)
    assert stripped_result == presentation_result and list(stripped) == presentation.findings
    assert header.dashboard_join_context is None
    assert header.model_dump() == presentation.model_copy(update={"findings": []}).model_dump()
