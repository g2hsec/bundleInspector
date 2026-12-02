"""RED contract for analysis-v7/public-v4 route inventory and loss evidence."""

from __future__ import annotations

import hashlib
import json
from typing import Any

import pytest
from pydantic import ValidationError

import bundleInspector.mcp_server.contract.analysis as analysis_contract
from bundleInspector.config import Config
from bundleInspector.mcp_server.contract import (
    AnalysisKind,
    AnalysisStage,
    AvailabilityState,
    CompletenessIssueCode,
    CompletenessIssueView,
    CompletenessTelemetry,
    FindingQuery,
    FindingSortKey,
    FindingSummary,
    ReasonCode,
)
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.public_view import (
    PUBLIC_PROJECTION_SCHEMA_VERSION,
    PublicReportProjector,
)
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import routes as route_module
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Evidence,
    Finding,
    Report,
    Severity,
)

_KEY = b"k" * 32
_AWS_DECODED = "AKIAABCDEFGHIJKLMNOP"
_AWS_ENCODED = "QUtJQUFCQ0RFRkdISUpLTE1OT1A="
_ATOB_TAG = "static-transform-atob"
_ROUTE_VALUE_TYPES = frozenset(
    {"client_route"}
)
_ROUTE_KINDS = frozenset(
    {
        "framework_declaration",
        "static_catalog",
        "static_enum",
        "next_file",
        "route_pattern",
        "chunk_inference",
    }
)
_ROUTE_LIMIT_REASONS = frozenset(
    {
        "route_static_resolution_budget_exhausted",
        "route_ast_node_budget_exhausted",
        "route_static_resolution_depth_exhausted",
        "route_static_value_length_exhausted",
        "route_catalog_depth_exhausted",
        "route_catalog_dynamic_mutation",
        "route_catalog_item_budget_exhausted",
        "route_finding_budget_exhausted",
        "route_collection_depth_exhausted",
    }
)

_ROUTE_LIMIT_CASES = (
    pytest.param(
        "_MAX_ROUTE_STATIC_WORK",
        0,
        'const ROUTES=["/x"];',
        "route_static_resolution_budget_exhausted",
        {"work": 1, "max_work": 0},
        id="static-resolution-work",
    ),
    pytest.param(
        "_MAX_ROUTE_AST_NODES",
        1,
        'const ROUTES=["/x"];',
        "route_ast_node_budget_exhausted",
        {"processed": 1, "limit": 1},
        id="ast-nodes",
    ),
    pytest.param(
        "_MAX_ROUTE_STATIC_DEPTH",
        0,
        'const A="/x"; const ROUTES=[A];',
        "route_static_resolution_depth_exhausted",
        {"max_depth": 0},
        id="static-resolution-depth",
    ),
    pytest.param(
        "_MAX_ROUTE_VALUE_LENGTH",
        1,
        'const ROUTES=["/long"];',
        "route_static_value_length_exhausted",
        {"value_length": 5, "max_value_length": 1},
        id="static-value-length",
    ),
    pytest.param(
        "_MAX_ROUTE_STATIC_DEPTH",
        0,
        'const ROUTES=[["/x"]];',
        "route_catalog_depth_exhausted",
        {"max_depth": 0},
        id="catalog-depth",
    ),
    pytest.param(
        "_MAX_ROUTE_CATALOG_ITEMS",
        0,
        'const ROUTES=["/x"];',
        "route_catalog_item_budget_exhausted",
        {"processed": 1, "limit": 0},
        id="catalog-items",
    ),
    pytest.param(
        "_MAX_ROUTE_FINDINGS",
        0,
        'const ROUTES=["/x"];',
        "route_finding_budget_exhausted",
        {"produced": 0, "limit": 0},
        id="route-findings",
    ),
    pytest.param(
        "_MAX_ROUTE_STATIC_DEPTH",
        0,
        (
            'const routes=[{path:"/x",children:[{path:"y"}]}];'
            "createRouter({routes});"
        ),
        "route_collection_depth_exhausted",
        {"max_depth": 0},
        id="collection-depth",
    ),
)

_ROUTE_SUMMARY_CASES = (
    (
        "framework",
        "/app",
        "client_route",
        {"framework": "react", "kind": "route"},
        "framework_declaration",
    ),
    (
        "catalog",
        "#/admin",
        "client_route",
        {"framework": "static-catalog", "kind": "route_catalog"},
        "static_catalog",
    ),
    (
        "enum",
        "/settings",
        "client_route",
        {"framework": "typescript-enum", "kind": "route_enum"},
        "static_enum",
    ),
    (
        "next-file",
        "/account",
        "client_route",
        {"framework": "next", "kind": "next_file_route"},
        "next_file",
    ),
    (
        "route-pattern",
        "/reports",
        "route_path",
        {"route": "/reports"},
        None,
    ),
    (
        "chunk",
        "/dashboard",
        "chunk_route",
        {"inferred_route": "/dashboard"},
        None,
    ),
)


def _analyze(source: str) -> tuple[list[Finding], dict[str, Any]]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    engine = RuleEngine(Config().rules)
    engine.register_defaults()
    return engine.analyze(ir, context), context.metadata


def _route_finding(
    *,
    finding_id: str,
    title: str,
    path: str,
    value_type: str,
    metadata: dict[str, object],
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id="route-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.MEDIUM,
        title=title,
        description=f"Declared route {path}",
        evidence=Evidence(
            file_url="fixture.js",
            file_hash="fixture-hash",
            line=1,
        ),
        extracted_value=path,
        value_type=value_type,
        tags=["route"],
        metadata=metadata,
    )


def _route_report() -> Report:
    findings = [
        _route_finding(
            finding_id=f"route-{index}",
            title=title,
            path=path,
            value_type=value_type,
            metadata=metadata,
        )
        for index, (title, path, value_type, metadata, _kind) in enumerate(
            _ROUTE_SUMMARY_CASES
        )
    ]
    report = Report(id="route-report", job_id="route-job", findings=findings)
    report.compute_summary()
    return report


def _report_with_route_issue(
    reason: str,
    counters: dict[str, int],
) -> Report:
    details: dict[str, object] = {
        "component": "route_detector",
        "reason": reason,
        "partial_results": True,
        **counters,
    }
    report = Report(
        id=f"report-{reason}",
        job_id=f"job-{reason}",
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[
                CompletenessIssue(
                    code="rule_analysis_incomplete",
                    stage="analyze",
                    message=(
                        "Rule analysis was incomplete "
                        f"(route_detector: {reason})"
                    ),
                    retryable=False,
                    affected_count=1,
                    details=details,
                )
            ],
        ),
    )
    report.compute_summary()
    return report


def _projected_code(value: object) -> str:
    return str(getattr(value, "value", value))


def test_analysis_schema_version_is_v7() -> None:
    assert analysis_contract.ANALYSIS_SCHEMA_VERSION == "mcp-ai-analysis-9"


def test_public_projection_schema_version_is_v6() -> None:
    assert PUBLIC_PROJECTION_SCHEMA_VERSION == 6


def test_route_inventory_summary_is_closed_strict_and_bounded() -> None:
    route_summary_model = getattr(
        analysis_contract,
        "RouteInventorySummary",
        None,
    )
    route_kind = getattr(analysis_contract, "RouteInventoryKind", None)
    route_execution_state = getattr(
        analysis_contract,
        "RouteExecutionState",
        None,
    )
    assert route_summary_model is not None
    assert route_kind is not None
    assert route_execution_state is not None
    assert {item.value for item in route_kind} == _ROUTE_KINDS
    assert {item.value for item in route_execution_state} == {"not_assessed"}

    route = route_summary_model(
        path="/" + ("a" * 2_047),
        kind="static_enum",
        execution_state="not_assessed",
    )
    assert route.model_dump(mode="json") == {
        "path": "/" + ("a" * 2_047),
        "kind": "static_enum",
        "execution_state": "not_assessed",
    }
    schema = route_summary_model.model_json_schema()
    assert schema["additionalProperties"] is False
    assert schema["properties"]["path"]["minLength"] == 1
    assert schema["properties"]["path"]["maxLength"] == 2_048

    with pytest.raises(ValidationError):
        route_summary_model(
            path="/" + ("a" * 2_048),
            kind="static_enum",
            execution_state="not_assessed",
        )
    with pytest.raises(ValidationError):
        route_summary_model(
            path=1,
            kind="static_enum",
            execution_state="not_assessed",
        )
    with pytest.raises(ValidationError):
        route_summary_model(
            path="/admin",
            kind="static_enum",
            execution_state="not_assessed",
            arbitrary="not-allowed",
        )


def test_query_findings_distinguishes_route_definitions_from_legacy_path_clues() -> None:
    report = _route_report()
    page = PrivilegedAnalysisProjector(_KEY).query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
        principal_id="principal",
        query=FindingQuery(tag="route", sort=FindingSortKey.FINDING_ID),
        limit=20,
    )
    by_title = {summary.title: summary for summary in page.findings}

    assert len(by_title) == len(_ROUTE_SUMMARY_CASES)
    for title, path, value_type, _metadata, expected_kind in _ROUTE_SUMMARY_CASES:
        summary = by_title[title]
        assert summary.value_type == value_type
        if expected_kind is None:
            assert summary.route_inventory is None
            assert summary.meaning.kind == "string_clue"
            continue
        assert summary.route_inventory.model_dump(mode="json") == {
            "path": path,
            "kind": expected_kind,
            "execution_state": "not_assessed",
        }


def test_finding_context_preserves_hash_route_identity_without_execution_claim() -> None:
    report = _route_report()
    finding = next(item for item in report.findings if item.title == "catalog")
    context = PrivilegedAnalysisProjector(_KEY).finding_context(
        report,
        finding,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
    )

    assert context.summary.route_inventory.model_dump(mode="json") == {
        "path": "#/admin",
        "kind": "static_catalog",
        "execution_state": "not_assessed",
    }


def test_finding_summary_requires_route_inventory_only_for_route_value_types() -> None:
    report = _route_report()
    projector = PrivilegedAnalysisProjector(_KEY)
    replacements = projector.replacements(report)
    route_summary = projector.project_finding_summary(
        report,
        report.findings[0],
        replacements,
        scope=report.id,
    )
    route_payload = route_summary.model_dump(mode="json")
    assert route_payload.pop("route_inventory", None) is not None
    with pytest.raises(ValidationError):
        FindingSummary.model_validate(route_payload)

    http_finding = Finding(
        id="http",
        rule_id="endpoint-detector",
        category=Category.ENDPOINT,
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        title="HTTP request",
        evidence=Evidence(
            file_url="fixture.js",
            file_hash="fixture-hash",
            line=1,
        ),
        extracted_value="/api/items",
        value_type="api_endpoint",
        tags=["http", "get"],
    )
    http_report = Report(
        id="http-report",
        job_id="http-job",
        findings=[http_finding],
    )
    http_report.compute_summary()
    http_summary = projector.project_finding_summary(
        http_report,
        http_finding,
        projector.replacements(http_report),
        scope=http_report.id,
    )
    assert http_summary.route_inventory is None
    invalid_http_payload = http_summary.model_dump(mode="json")
    invalid_http_payload["route_inventory"] = {
        "path": "/api/items",
        "kind": "route_pattern",
        "execution_state": "not_assessed",
    }
    with pytest.raises(ValidationError):
        FindingSummary.model_validate(invalid_http_payload)


def test_public_v4_preserves_route_query_and_fragment_identity() -> None:
    values = ("#/admin", "/admin#settings", "/admin?tab=settings#details")
    findings = [
        _route_finding(
            finding_id=f"public-route-{index}",
            title=f"route-{index}",
            path=value,
            value_type="client_route",
            metadata={"framework": "static-catalog", "kind": "route_catalog"},
        )
        for index, value in enumerate(values)
    ]
    report = Report(
        id="public-route-report",
        job_id="public-route-job",
        findings=findings,
    )
    report.compute_summary()

    page = PublicReportProjector(_KEY).project(report)
    by_title = {finding.title: finding.masked_value for finding in page.findings}

    assert by_title == {
        f"route-{index}": value
        for index, value in enumerate(values)
    }
    assert page.schema_version == 6


@pytest.mark.parametrize(
    ("constant_name", "limit", "source", "reason", "counters"),
    _ROUTE_LIMIT_CASES,
)
def test_route_detector_emits_each_closed_limit_event_locally(
    monkeypatch: pytest.MonkeyPatch,
    constant_name: str,
    limit: int,
    source: str,
    reason: str,
    counters: dict[str, int],
) -> None:
    monkeypatch.setattr(route_module, constant_name, limit)
    _findings, metadata = _analyze(source)
    events = metadata.get("analysis_incomplete")
    assert isinstance(events, list)
    event = next(
        item
        for item in events
        if isinstance(item, dict) and item.get("reason") == reason
    )

    assert event == {
        "component": "route_detector",
        "reason": reason,
        "partial_results": True,
        **counters,
    }


def test_analysis_v7_declares_all_route_limit_issue_codes_and_telemetry_fields() -> None:
    assert _ROUTE_LIMIT_REASONS <= {
        item.value for item in CompletenessIssueCode
    }
    telemetry_properties = CompletenessTelemetry.model_json_schema()["properties"]
    assert {
        "partial_results",
        "work",
        "max_work",
        "processed",
        "limit",
        "max_depth",
        "value_length",
        "max_value_length",
        "produced",
    } <= set(telemetry_properties)

    valid = CompletenessIssueView(
        code="route_static_value_length_exhausted",
        stage=AnalysisStage.ANALYZE,
        state=AvailabilityState.FAILED,
        reason_code=ReasonCode.ANALYSIS_ISSUE,
        affected_count=1,
        telemetry=CompletenessTelemetry(
            partial_results=True,
            value_length=2_049,
            max_value_length=2_048,
        ),
    )
    assert valid.telemetry is not None
    assert valid.telemetry.value_length == 2_049

    for invalid_counter in (True, 1.0, 1 << 53):
        with pytest.raises(ValidationError):
            CompletenessIssueView(
                code="route_static_value_length_exhausted",
                stage=AnalysisStage.ANALYZE,
                state=AvailabilityState.FAILED,
                reason_code=ReasonCode.ANALYSIS_ISSUE,
                affected_count=1,
                telemetry=CompletenessTelemetry(
                    partial_results=True,
                    value_length=invalid_counter,
                    max_value_length=2_048,
                ),
            )
    for invalid_partial in (1, "true"):
        with pytest.raises(ValidationError):
            CompletenessTelemetry(partial_results=invalid_partial)
    with pytest.raises(ValidationError):
        CompletenessIssueView(
            code="route_static_value_length_exhausted",
            stage=AnalysisStage.ANALYZE,
            state=AvailabilityState.FAILED,
            reason_code=ReasonCode.ANALYSIS_ISSUE,
            affected_count=1,
            telemetry=CompletenessTelemetry(partial_results=True),
        )


@pytest.mark.parametrize(
    ("code", "counters"),
    (
        (
            "route_static_resolution_budget_exhausted",
            {"work": 1, "max_work": 1},
        ),
        (
            "route_ast_node_budget_exhausted",
            {"processed": 0, "limit": 1},
        ),
        (
            "route_static_value_length_exhausted",
            {"value_length": 1, "max_value_length": 1},
        ),
        (
            "route_catalog_item_budget_exhausted",
            {"processed": 1, "limit": 1},
        ),
        (
            "route_finding_budget_exhausted",
            {"produced": 0, "limit": 1},
        ),
    ),
)
def test_route_limit_dto_rejects_impossible_exhaustion_arithmetic(
    code: str,
    counters: dict[str, int],
) -> None:
    with pytest.raises(ValidationError):
        CompletenessIssueView(
            code=code,
            stage=AnalysisStage.ANALYZE,
            state=AvailabilityState.FAILED,
            reason_code=ReasonCode.ANALYSIS_ISSUE,
            affected_count=1,
            telemetry=CompletenessTelemetry(
                partial_results=True,
                **counters,
            ),
        )


@pytest.mark.parametrize(
    ("_constant_name", "_limit", "_source", "reason", "counters"),
    _ROUTE_LIMIT_CASES,
)
def test_public_v4_promotes_each_route_limit_reason_and_counters(
    _constant_name: str,
    _limit: int,
    _source: str,
    reason: str,
    counters: dict[str, int],
) -> None:
    report = _report_with_route_issue(reason, counters)
    local_details = report.completeness.issues[0].details
    assert local_details == {
        "component": "route_detector",
        "reason": reason,
        "partial_results": True,
        **counters,
    }

    public_issue = (
        PublicReportProjector(_KEY)
        .project(report)
        .completeness.issues[0]
    )
    assert public_issue.code == reason
    assert public_issue.details == {
        "partial_results": True,
        **counters,
    }


@pytest.mark.parametrize(
    ("_constant_name", "_limit", "_source", "reason", "counters"),
    _ROUTE_LIMIT_CASES,
)
def test_analysis_v7_promotes_each_route_limit_reason_and_counters(
    _constant_name: str,
    _limit: int,
    _source: str,
    reason: str,
    counters: dict[str, int],
) -> None:
    report = _report_with_route_issue(reason, counters)
    issue = PrivilegedAnalysisProjector(_KEY).completeness(report).issues[0]

    assert _projected_code(issue.code) == reason
    assert issue.telemetry is not None
    telemetry = issue.telemetry.model_dump(mode="json")
    assert telemetry["partial_results"] is True
    for name, value in counters.items():
        assert telemetry[name] == value


def test_analysis_v7_promotes_dynamic_route_loss_without_private_details() -> None:
    report = _report_with_route_issue("route_catalog_dynamic_mutation", {})
    local_details = report.completeness.issues[0].details
    local_details.update(
        {
            "declaration_name": "PRIVATE_ADMIN_ROUTES",
            "mutation_kind": "computed_member",
            "line": 41,
        }
    )

    issue = PrivilegedAnalysisProjector(_KEY).completeness(report).issues[0]
    payload = issue.model_dump_json()

    assert _projected_code(issue.code) == "route_catalog_dynamic_mutation"
    assert issue.telemetry is not None
    assert issue.telemetry.model_dump(
        mode="json",
        exclude_defaults=True,
        exclude_none=True,
    ) == {
        "partial_results": True
    }
    assert "PRIVATE_ADMIN_ROUTES" not in payload
    assert "computed_member" not in payload
    assert '"line"' not in payload

    with pytest.raises(ValidationError):
        CompletenessIssueView(
            code="route_catalog_dynamic_mutation",
            stage=AnalysisStage.ANALYZE,
            state=AvailabilityState.FAILED,
            reason_code=ReasonCode.ANALYSIS_ISSUE,
            affected_count=1,
            telemetry=CompletenessTelemetry(
                partial_results=True,
                processed=1,
            ),
        )


def test_malformed_route_limit_event_is_not_promoted() -> None:
    report = _report_with_route_issue(
        "route_ast_node_budget_exhausted",
        {"processed": 1, "limit": 1},
    )
    report.completeness.issues[0].details["processed"] = True

    public_issue = (
        PublicReportProjector(_KEY)
        .project(report)
        .completeness.issues[0]
    )
    privileged_issue = (
        PrivilegedAnalysisProjector(_KEY)
        .completeness(report)
        .issues[0]
    )

    assert public_issue.code == "rule_analysis_incomplete"
    assert public_issue.details.get("processed") is not True
    assert _projected_code(privileged_issue.code) == "rule_analysis_incomplete"
    assert privileged_issue.telemetry is None


def test_static_atob_secret_mcp_projections_preserve_original_value() -> None:
    findings, _metadata = _analyze(
        f'const credential=atob("{_AWS_ENCODED}");'
    )
    secret = next(
        finding
        for finding in findings
        if finding.category is Category.SECRET
        and finding.value_type == "aws_access_key"
    )
    decoded_digest = hashlib.sha256(
        _AWS_DECODED.encode("latin-1")
    ).hexdigest()
    assert secret.metadata["decoded_value_sha256"] == decoded_digest

    report = Report(
        id="atob-report",
        job_id="atob-job",
        findings=[secret],
    )
    report.compute_summary()
    public_page = PublicReportProjector(_KEY).project(report)
    projector = PrivilegedAnalysisProjector(_KEY)
    privileged_page = projector.query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
        principal_id="principal",
        query=FindingQuery(),
        limit=10,
    )
    context = projector.finding_context(
        report,
        secret,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
    )
    blobs = (
        public_page.model_dump_json(),
        privileged_page.model_dump_json(),
        context.model_dump_json(),
    )

    for blob in blobs:
        assert _AWS_DECODED not in blob
        assert secret.extracted_value in blob
        assert decoded_digest not in blob
        assert "decoded_value_sha256" not in blob
        assert "static_transform" not in blob


def test_static_atob_secret_tag_survives_both_mcp_projections() -> None:
    findings, _metadata = _analyze(
        f'const credential=atob("{_AWS_ENCODED}");'
    )
    secret = next(
        finding
        for finding in findings
        if finding.category is Category.SECRET
        and finding.value_type == "aws_access_key"
    )
    report = Report(
        id="atob-tag-report",
        job_id="atob-tag-job",
        findings=[secret],
    )
    report.compute_summary()
    public_page = PublicReportProjector(_KEY).project(report)
    projector = PrivilegedAnalysisProjector(_KEY)
    privileged_page = projector.query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
        principal_id="principal",
        query=FindingQuery(),
        limit=10,
    )
    context = projector.finding_context(
        report,
        secret,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
    )

    assert _ATOB_TAG in secret.tags
    assert _ATOB_TAG in public_page.findings[0].tags
    assert _ATOB_TAG in privileged_page.findings[0].tags
    assert _ATOB_TAG in context.summary.tags

    filtered = projector.query_findings(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=report.id,
        principal_id="principal",
        query=FindingQuery(tag=_ATOB_TAG),
        limit=10,
    )
    assert filtered.returned == 1
    assert _ATOB_TAG in filtered.findings[0].tags


def test_route_inventory_contract_covers_only_the_shared_route_value_types() -> None:
    assert _ROUTE_VALUE_TYPES == frozenset(
        {"client_route"}
    )
    route_summary_model = getattr(
        analysis_contract,
        "RouteInventorySummary",
        None,
    )
    assert route_summary_model is not None
    encoded_schema = json.dumps(
        FindingSummary.model_json_schema(),
        sort_keys=True,
    )
    assert '"route_inventory"' in encoded_schema
    assert '"RouteInventorySummary"' in encoded_schema
