from __future__ import annotations

import asyncio
import base64
import errno
import gc
import hashlib
import hmac
import inspect
import json
import os
import subprocess
import sys
import tempfile
import tracemalloc
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Literal

import pytest
from mcp.shared.exceptions import McpError
from mcp.types import CallToolResult
from pydantic import ValidationError

import bundleInspector.mcp_server.server as server_module
import bundleInspector.mcp_server.service as service_module
import bundleInspector.storage.atomic as atomic_module
from bundleInspector.core.job_queue import Job, JobQueue, JobStatus
from bundleInspector.core.report_finalizer import mark_report_presentation_only
from bundleInspector.correlator.graph import Correlator
from bundleInspector.mcp_server.server import create_server
from bundleInspector.mcp_server.service import MCPService, PublicResourceUnavailable
from bundleInspector.mcp_server.snapshot_cache import (
    MAX_SNAPSHOT_CACHE_BYTES,
    MAX_SNAPSHOT_CACHE_ITEMS,
    SnapshotCacheLimits,
)
from bundleInspector.reporter.public_view import (
    _PUBLIC_CAPPED_PASS_NAMES,
    PUBLIC_PROJECTION_SCHEMA_VERSION,
    CursorError,
    PublicProjectionLimits,
    PublicReportProjector,
)
from bundleInspector.reporter.redaction import sanitize_uri
from bundleInspector.storage.atomic import UnsafePathError
from bundleInspector.storage.finding_store import (
    REPORT_HEAD_KEY_NAME,
    REPORT_TRANSACTION_NAME,
    FindingStore,
)
from bundleInspector.storage.job_repository import (
    JobAccessError,
    JobRepository,
    ReportStorageGeneration,
)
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
    Severity,
)


def _make_directory_alias(link: Path, target: Path) -> Literal["symlink", "junction"]:
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError as symlink_error:
        if (
            os.name != "nt"
            or getattr(symlink_error, "winerror", None) != 1314
        ):
            raise AssertionError("directory symlink creation failed") from symlink_error
        created = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(target)],
            capture_output=True,
            check=False,
            text=True,
        )
        if created.returncode != 0:
            raise AssertionError(
                f"directory junction creation failed: {created.stderr.strip()}"
            ) from symlink_error
        return "junction"
    return "symlink"


def _make_file_alias(link: Path, target: Path) -> Literal["symlink", "hardlink"]:
    try:
        link.symlink_to(target)
    except OSError as symlink_error:
        if (
            os.name != "nt"
            or getattr(symlink_error, "winerror", None) != 1314
        ):
            raise AssertionError("file symlink creation failed") from symlink_error
        try:
            os.link(target, link)
        except OSError as hardlink_error:
            raise AssertionError("file hard-link creation failed") from hardlink_error
        return "hardlink"
    return "symlink"


def _report(count: int = 5) -> Report:
    secret = "sk_live_0123456789abcdefghij0123"
    findings = [
        Finding(
            rule_id="endpoint-detector",
            category=Category.ENDPOINT,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            title=f"Endpoint {index}",
            evidence=Evidence(
                file_url=f"https://user:pass@example.com/app.js?token={secret}",
                file_hash="h",
                line=index + 1,
                snippet=f'fetch("/api/{index}", {{Authorization: "Bearer {secret}"}})',
            ),
            extracted_value=f"/api/{index}?token={secret}",
            value_type="api_endpoint",
        )
        for index in range(count)
    ]
    findings.append(Finding(
        rule_id="custom-secret-rule",
        category=Category.SECRET,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="Secret",
        evidence=Evidence(file_url="https://example.com/a.js", file_hash="h", line=1),
        extracted_value=secret,
    ))
    correlation = Correlation(
        id="correlation-1",
        edge_type=EdgeType.IMPORT,
        source_finding_id=findings[0].id,
        target_finding_id=findings[1].id,
        confidence=Confidence.HIGH,
        reasoning="same module",
    )
    cluster = Cluster(
        id="cluster-1",
        name="API surface",
        finding_ids=[findings[0].id, findings[1].id],
    )
    report = Report(
        id="report-1",
        job_id="job-1",
        seed_urls=[f"https://user:pass@example.com/?token={secret}"],
        findings=findings,
        assets=[JSAsset(
            id="asset-1",
            url=f"https://example.com/a.js?token={secret}",
            content=secret.encode(),
            content_hash="abc",
            size=len(secret),
        )],
        correlations=[correlation],
        clusters=[cluster],
    )
    report.compute_summary()
    return report


def _tree_hash(root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _cursor_payload(cursor: str) -> dict[str, object]:
    packed = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
    payload = json.loads(packed[:-32])
    assert isinstance(payload, dict)
    return payload


def _assert_public_revision(value: object) -> None:
    assert isinstance(value, str)
    assert len(value) == 64
    assert set(value) <= set("0123456789abcdef")


def _decode_tool_result(result: CallToolResult) -> dict[str, object]:
    assert not result.isError
    text = "".join(item.text for item in result.content if hasattr(item, "text"))
    payload = json.loads(text)
    assert isinstance(payload, dict)
    assert result.structuredContent == payload
    return payload


def _leak_surface(payload: dict[str, object]) -> str:
    """Serialized payload with its legitimate opaque IDs removed.

    Opaque IDs are one-way HMAC derivations (`job-<token>`, `report-<token>`) that may coincidentally
    contain a raw ID as a substring, so a raw-ID *leak* is any occurrence outside those opaque values.
    Stripping them makes the raw-ID leak assertion deterministic without weakening it.
    """
    encoded = json.dumps(payload, sort_keys=True)
    for key in ("job_id", "report_id"):
        value = payload.get(key)
        if isinstance(value, str):
            encoded = encoded.replace(value, "")
    return encoded


def test_public_pages_are_opaque_join_stable_and_revision_bound() -> None:
    report = _report()
    canaries = {
        "CANARY_REPORT_SECRET",
        "CANARY_JOB_SECRET",
        "CANARY_FINDING_A_SECRET",
        "CANARY_FINDING_B_SECRET",
        "CANARY_ASSET_SECRET",
        "CANARY_CORRELATION_SECRET",
        "CANARY_CLUSTER_SECRET",
    }
    report.id, report.job_id = "CANARY_REPORT_SECRET", "CANARY_JOB_SECRET"
    report.findings[0].id = "CANARY_FINDING_A_SECRET"
    report.findings[1].id = "CANARY_FINDING_B_SECRET"
    report.assets[0].id = "CANARY_ASSET_SECRET"
    report.correlations[0].id = "CANARY_CORRELATION_SECRET"
    report.correlations[0].source_finding_id = report.findings[0].id
    report.correlations[0].target_finding_id = report.findings[1].id
    report.clusters[0].id = "CANARY_CLUSTER_SECRET"
    report.clusters[0].finding_ids = [report.findings[0].id, report.findings[1].id]
    report.findings[0].evidence.file_url = "file:///C:/Users/alice/secret/app.js"
    report.findings[1].evidence.file_url = r"\\server\share\alice\secret.js"

    projector = PublicReportProjector(b"k" * 32)
    cursor = None
    public_finding_ids: list[str] = []
    revisions: set[str] = set()
    while True:
        page = projector.project(
            report,
            page_kind="findings",
            limit=2,
            cursor=cursor,
            principal_id="alice",
        )
        public_finding_ids.extend(item.id for item in page.findings)
        assert page.schema_version == PUBLIC_PROJECTION_SCHEMA_VERSION
        _assert_public_revision(page.revision)
        revisions.add(page.revision)
        cursor = page.next_cursor
        if cursor is None:
            break

    assert len(public_finding_ids) == len(report.findings)
    assert len(set(public_finding_ids)) == len(public_finding_ids)
    assert not canaries.intersection(public_finding_ids)
    correlation_page = projector.project(report, page_kind="correlations", principal_id="alice")
    cluster_page = projector.project(report, page_kind="clusters", principal_id="alice")
    assert correlation_page.correlations[0].source_finding_id == public_finding_ids[0]
    assert correlation_page.correlations[0].target_finding_id == public_finding_ids[1]
    assert cluster_page.clusters[0].finding_ids == public_finding_ids[:2]
    assert len(revisions) == 1
    projected_finding = projector.project(report, limit=1).findings[0].model_dump(
        mode="json"
    )
    assert set(projected_finding) == {
        "id",
        "rule_id",
        "category",
        "severity",
        "confidence",
        "title",
        "description",
        "value_type",
        "masked_value",
        "risk_tier",
        "risk_score",
        "raw_severity",
        "raw_risk_tier",
        "raw_risk_score",
        "evidence",
        "tags",
        "tags_total",
        "tags_truncated",
        "is_noise",
        "confirmed",
        "likely_false_positive",
        "third_party_file",
    }

    payload = json.dumps(page.model_dump(mode="json"))
    payload += json.dumps(correlation_page.model_dump(mode="json"))
    payload += json.dumps(cluster_page.model_dump(mode="json"))
    assert not any(canary in payload for canary in canaries)
    assert "sk_live_" not in payload
    assert "user:pass" not in payload
    assert "?token=" not in payload
    assert "C:/Users/alice" not in payload
    assert r"server\\share\\alice" not in payload
    assert "[local-resource]" in json.dumps(
        projector.project(report, page_kind="findings", limit=100).model_dump(mode="json")
    )

    first = projector.project(report, limit=2, principal_id="alice")
    assert first.next_cursor
    with pytest.raises(CursorError):
        projector.project(report, limit=2, cursor=first.next_cursor, principal_id="bob")
    tampered = first.next_cursor[:-1] + ("A" if first.next_cursor[-1] != "A" else "B")
    with pytest.raises(CursorError):
        projector.project(report, limit=2, cursor=tampered, principal_id="alice")

    report.findings[0].title = "Same ID, changed public title"
    with pytest.raises(CursorError):
        projector.project(report, limit=2, cursor=first.next_cursor, principal_id="alice")


def test_report_cursor_uses_opaque_principal_binding() -> None:
    principal = "TENANT_CANARY_alice@example.com"
    page = PublicReportProjector(b"k" * 32).project(
        _report(),
        limit=1,
        principal_id=principal,
    )

    assert page.next_cursor is not None
    payload = _cursor_payload(page.next_cursor)
    assert principal not in page.next_cursor
    assert principal not in json.dumps(payload)
    assert "principal_id" not in payload
    assert str(payload["principal"]).startswith("principal-")
    assert payload["schema_version"] == PUBLIC_PROJECTION_SCHEMA_VERSION
    assert payload["kind"] == "report"


def test_public_report_revision_is_keyed_and_principal_scoped() -> None:
    report = _report()
    report.findings[0].title = "password1"
    projector = PublicReportProjector(b"k" * 32)
    observed = projector.project(report, principal_id="alice").revision
    _assert_public_revision(observed)
    assert observed == projector.project(report, principal_id="alice").revision
    assert observed != projector.project(report, principal_id="bob").revision
    assert observed != PublicReportProjector(b"x" * 32).project(
        report,
        principal_id="alice",
    ).revision

    attacker_candidates: set[str] = set()
    for password in ("password1", "password2"):
        candidate = report.model_copy(deep=True)
        candidate.findings[0].title = password
        attacker_candidates.add(
            PublicReportProjector(b"x" * 32).project(
                candidate,
                principal_id="alice",
            ).revision
        )
    assert observed not in attacker_candidates


def test_frozen_public_v1_report_cursor_is_rejected_by_v4_projection() -> None:
    findings = [
        Finding(
            id=f"finding-legacy-{index}",
            rule_id="endpoint-detector",
            category=Category.ENDPOINT,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            title=f"Endpoint {index}",
            description="fixed",
            value_type="url",
            evidence=Evidence(
                file_url="https://example.invalid/app.js",
                file_hash="a" * 64,
                line=index + 1,
                column=1,
            ),
            extracted_value=f"/api/{index}",
            masked_value=f"/api/{index}",
        )
        for index in range(2)
    ]
    report = Report(
        id="report-legacy-v1",
        job_id="job-legacy-v1",
        created_at=datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc),
        completed_at=datetime(2026, 1, 2, 3, 4, 6, tzinfo=timezone.utc),
        duration_seconds=1.0,
        findings=findings,
    )
    projector = PublicReportProjector(b"k" * 32)
    prepared = projector.prepare_report(report, principal_id="local")
    # Captured from the pre-change projector's emitted first-page continuation.
    legacy_cursor = (
        "eyJsaW1pdCI6MSwib2Zmc2V0IjoxLCJwYWdlX2tpbmQiOiJmaW5kaW5ncyIs"
        "InByaW5jaXBhbCI6InByaW5jaXBhbC10UzdqZldtMjZsU2tjOWlmWnF1cWhv"
        "c2QiLCJyZXBvcnRfaWQiOiJyZXBvcnQtQ28tR184THN5RmVaSGJLRW1zN25x"
        "Y2xOIiwicmV2aXNpb24iOiI1ZmE5NGVhMDZkMDI2ODViMzZiOTk4M2QifYuR"
        "wPByJoj2Qv2A4Rd3Md-tTtgKBFQSiyvLaW1hMS6E"
    )
    assert _cursor_payload(legacy_cursor) == {
        "report_id": "report-Co-G_8LsyFeZHbKEms7nqclN",
        "revision": "5fa94ea06d02685b36b9983d",
        "page_kind": "findings",
        "limit": 1,
        "principal": "principal-tS7jfWm26lSkc9ifZquqhosd",
        "offset": 1,
    }

    with pytest.raises(CursorError, match="revision") as legacy_error:
        projector.project_prepared(
            prepared,
            page_kind="findings",
            limit=1,
            cursor=legacy_cursor,
        )
    assert "restart pagination without a cursor" in str(legacy_error.value)
    restarted = projector.project_prepared(
        prepared,
        page_kind="findings",
        limit=1,
    )
    assert restarted.page_offset == 0
    assert restarted.next_cursor is not None


def test_public_projection_masks_arbitrary_discovered_secret_in_all_text_fields() -> None:
    secret = "ARBITRARY_CANARY_CREDENTIAL_93af750bc1"
    report = _report()
    secret_finding = report.findings[-1]
    secret_finding.extracted_value = secret
    secret_finding.masked_value = "ARBI***0bc1"
    secret_finding.rule_id = f"rule-{secret}"
    secret_finding.title = f"Secret {secret}"
    secret_finding.description = f"Found credential {secret}"
    secret_finding.value_type = f"type-{secret}"
    secret_finding.tags = [f"tag-{secret}"]
    report.findings[0].description = f"Endpoint uses {secret}"
    secret_uri = f"https://{secret}.example.com/private/app.js?token={secret}"
    report.seed_urls = [secret_uri]
    report.assets[0].url = secret_uri
    report.findings[0].evidence.file_url = secret_uri
    report.findings[0].evidence.original_file_url = secret_uri
    report.findings[0].metadata["third_party_file"] = secret_uri
    report.correlations[0].reasoning = f"Shared value {secret}"
    report.clusters[0].name = f"Cluster {secret}"
    report.clusters[0].description = f"Contains {secret}"
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[
            CompletenessIssue(
                code=f"code-{secret}",
                stage=f"stage-{secret}",
                message=f"Message {secret}",
                details={
                    f"key-{secret}": f"value-{secret}",
                    "nested": {f"nested-key-{secret}": f"nested-value-{secret}"},
                },
            )
        ],
    )

    projector = PublicReportProjector(b"k" * 32)
    payload = json.dumps(
        {
            kind: projector.project(report, page_kind=kind, limit=100).model_dump(
                mode="json"
            )
            for kind in ("findings", "assets", "correlations", "clusters")
        }
    )

    assert secret not in payload
    assert secret.lower() not in payload.lower()
    assert "ARBI***0bc1" not in payload
    assert "***redacted***" in payload


def test_public_summary_ignores_stale_internal_cache_and_arbitrary_keys() -> None:
    secret = "ARBITRARY_SUMMARY_SECRET_4ec973"
    report = _report()
    report.findings[-1].extracted_value = secret
    report.findings[-1].masked_value = "SUMM***c973"
    report.summary.total_js_files = 999
    report.summary.total_findings = 999
    report.summary.total_correlations = 999
    report.summary.total_clusters = 999
    report.summary.findings_by_severity = {secret: 999}
    report.summary.findings_by_category = {secret: 999}
    report.summary.findings_by_tier = {secret: 999}

    page = PublicReportProjector(b"k" * 32).project(report, limit=1)
    payload = page.model_dump_json()

    assert secret not in payload
    assert page.summary.total_js_files == len(report.assets)
    assert page.summary.total_findings == len(report.findings)
    assert page.summary.total_correlations == len(report.correlations)
    assert page.summary.total_clusters == len(report.clusters)
    assert page.summary.findings_by_severity[Severity.MEDIUM.value] == 5
    assert page.summary.findings_by_severity[Severity.HIGH.value] == 1
    assert page.summary.findings_by_category[Category.ENDPOINT.value] == 5
    assert page.summary.findings_by_category[Category.SECRET.value] == 1
    assert report.summary.total_findings == 999
    assert report.summary.findings_by_category == {secret: 999}


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("duration_seconds", float("inf")),
        ("risk_score", float("nan")),
    ],
)
def test_public_projection_rejects_mutated_nonfinite_numbers(field: str, value: float) -> None:
    report = _report()
    if field == "duration_seconds":
        report.duration_seconds = value
    else:
        report.findings[0].risk_score = value

    with pytest.raises(ValidationError, match="finite number"):
        PublicReportProjector(b"k" * 32).project(report, limit=1)


def test_internal_report_models_reject_nonfinite_numbers() -> None:
    with pytest.raises(ValidationError, match="finite number"):
        Report(duration_seconds=float("inf"))
    finding_payload = _report().findings[0].model_dump()
    finding_payload["risk_score"] = float("nan")
    with pytest.raises(ValidationError, match="finite number"):
        Finding.model_validate(finding_payload)


@pytest.mark.parametrize(
    ("reason", "code", "retryable"),
    (
        ("persistence_failed", "report_persistence_failed", True),
        (
            "mcp_publication_unavailable",
            "report_mcp_publication_unavailable",
            False,
        ),
    ),
)
def test_public_completeness_preserves_closed_publication_loss(
    reason: Literal["persistence_failed", "mcp_publication_unavailable"],
    code: str,
    retryable: bool,
) -> None:
    report = _report(1)
    mark_report_presentation_only(report, reason=reason)

    issue = PublicReportProjector(b"k" * 32).project(report, limit=1).completeness.issues[0]

    assert issue.code == code
    assert issue.stage == "report"
    assert issue.message == f"Analysis coverage was reduced ({code})"
    assert issue.retryable is retryable
    assert issue.affected_count == 1
    assert issue.details == {}


def test_public_completeness_normalizes_nonfinite_telemetry_scalars() -> None:
    report = _report()
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[CompletenessIssue(
            code="parse_incomplete",
            stage="parse",
            message="invalid numeric sample",
            details={
                "limit": 1.25,
                "status": float("nan"),
                "nested": {"infinite": float("inf"), "count": 2},
            },
        )],
    )

    page = PublicReportProjector(b"k" * 32).project(report, limit=1)
    details = page.completeness.issues[0].details

    assert details == {
        "limit": 1.25,
        "status": None,
    }
    assert "NaN" not in page.model_dump_json()
    assert "Infinity" not in page.model_dump_json()


def test_public_completeness_normalizes_negative_and_oversized_counters() -> None:
    report = _report()
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[CompletenessIssue(
            code="parse_incomplete",
            stage="parse",
            message="invalid counters",
            details={
                "capped_passes": {
                    "_add_import_edges": 2,
                    "_add_taint_chain_edges": -1,
                    "PRIVATE_PASS_CANARY": 9,
                },
                "limit": -1,
                "processed": 1 << 64,
                "timeout_seconds": -0.25,
                "partial_results": True,
            },
        )],
    )

    page = PublicReportProjector(b"k" * 32).project(report, limit=1)

    assert page.completeness.issues[0].details == {
        "capped_passes": {
            "_add_import_edges": 2,
            "_add_taint_chain_edges": None,
        },
        "limit": None,
        "partial_results": True,
        "processed": None,
        "timeout_seconds": None,
    }
    assert "18446744073709551616" not in page.model_dump_json()
    assert "PRIVATE_PASS_CANARY" not in page.model_dump_json()


def test_public_completeness_preserves_typed_collection_resume_and_graph_loss() -> None:
    reason_codes = (
        "analysis_parse_result_missing",
        "collector_cap_events_truncated",
        "collector_cap_invalid",
        "collector_retryable_failures_truncated",
        "collector_telemetry_invalid",
        "collector_terminal_failures_truncated",
        "crawl_cap_reached",
        "static_http_terminal",
        "static_redirect_not_followed",
        "static_request_policy_blocked",
        "static_response_too_large",
        "static_redirect_limit_exceeded",
        "static_max_pages_reached",
        "static_page_link_limit",
        "manifest_access_denied",
        "manifest_redirect_not_followed",
        "manifest_request_policy_blocked",
        "manifest_response_too_large",
        "manifest_redirect_limit_exceeded",
        "headless_navigation_http_terminal",
        "headless_link_navigation_http_terminal",
        "headless_link_navigation_policy_blocked",
        "headless_route_discovery_limit",
        "headless_route_exploration_limit",
        "headless_interactive_element_limit",
        "headless_max_pages_reached",
        "headless_page_link_limit",
        "headless_browser_link_limit",
        "resume_parse_source_missing",
        "resume_cap_loss_ledger_invalid",
    )
    report = _report()
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[
            CompletenessIssue(
                code=code,
                stage=(
                    "resume"
                    if code == "resume_parse_source_missing"
                    else ("analyze" if code == "analysis_parse_result_missing" else "crawl")
                ),
                message="private diagnostic is not projected",
                affected_count=2,
                details={
                    "event_count": 1,
                    "failure_count": 2,
                    "discovered": 21,
                    "retained": 20,
                    "dropped": 1,
                    "resumable_frontier": True,
                    "status_codes": [302, 403, True, -1],
                },
            )
            for code in reason_codes
        ]
        + [
            CompletenessIssue(
                code="correlation_graph_truncated",
                stage="correlate",
                message="private graph diagnostic",
                affected_count=4,
                details={
                    "truncated_candidates": 3,
                    "truncated_candidates_lower_bound": 4,
                    "truncated_candidates_unknown": 1,
                    "truncated": True,
                    "capped_passes": {"_add_import_edges": 4},
                },
            )
        ],
    )

    page = PublicReportProjector(b"k" * 32).project(report, limit=1)

    assert tuple(issue.code for issue in page.completeness.issues[:-1]) == reason_codes
    collection = page.completeness.issues[0].details
    assert collection == {
        "discovered": 21,
        "dropped": 1,
        "event_count": 1,
        "failure_count": 2,
        "resumable_frontier": True,
        "retained": 20,
        "status_codes": [302, 403],
    }
    assert page.completeness.issues[-1].details == {
        "capped_passes": {"_add_import_edges": 4},
        "truncated_candidates": 3,
        "truncated_candidates_lower_bound": 4,
        "truncated_candidates_unknown": 1,
        "truncated": True,
    }


def test_public_projection_bounds_near_match_status_codes_without_mutating_input() -> None:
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

    page = PublicReportProjector(b"k" * 32).project(report, limit=1)
    details = page.completeness.issues[0].details

    assert details["status_codes"] == list(range(status_limit))
    assert details["status_codes_truncated"] is True
    assert report.model_dump(mode="python") == before


def test_public_projection_preserves_closed_runtime_observation_loss() -> None:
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

    issue = PublicReportProjector(b"k" * 32).project(report, limit=1).completeness.issues[0]

    assert issue.code == "headless_runtime_observation_limit"
    assert issue.details == {
        "request_limit": 4096,
        "truncated": True,
        "websocket_limit": 4096,
    }
    assert issue.retryable is False


def test_public_projection_rejects_malformed_runtime_observation_limits() -> None:
    report = _report()
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[
            CompletenessIssue(
                code="headless_runtime_observation_limit",
                stage="crawl",
                message="Runtime request observations exceeded the bounded retention limit",
                affected_count=1,
                details={
                    "request_limit": True,
                    "websocket_limit": 1 << 63,
                    "truncated": True,
                },
            )
        ],
    )

    issue = PublicReportProjector(b"k" * 32).project(report, limit=1).completeness.issues[0]

    assert issue.code == "collector_telemetry_invalid"
    assert issue.message == "Analysis coverage was reduced (collector_telemetry_invalid)"
    assert issue.retryable is False
    assert issue.affected_count == 1
    assert issue.details == {}


def test_public_capped_pass_allowlist_tracks_every_correlator_pass() -> None:
    correlator_passes = {
        name
        for name, member in inspect.getmembers(Correlator, predicate=inspect.isfunction)
        if name.startswith("_add_")
    }

    assert _PUBLIC_CAPPED_PASS_NAMES == correlator_passes


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("risk_score", -0.1),
        ("end_line", -1),
        ("end_column", -1),
        ("original_line", -1),
        ("original_column", -1),
    ],
)
def test_public_projection_rejects_negative_scores_and_optional_positions(
    field: str,
    value: float | int,
) -> None:
    report = _report()
    if field == "risk_score":
        report.findings[0].risk_score = value
    else:
        setattr(report.findings[0].evidence, field, value)

    with pytest.raises(ValidationError, match="greater than or equal to 0"):
        PublicReportProjector(b"k" * 32).project(report, limit=1)


def test_public_secret_index_is_linear_in_distinct_input_bytes() -> None:
    count = 100
    findings = []
    secrets: list[str] = []
    for index in range(count):
        secret = f"UNIQUE_SECRET_{index:05d}_abcdefghijklmnopqrstuvwxyz"
        secrets.append(secret)
        findings.append(Finding(
            rule_id="secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title=f"Secret {secret}",
            evidence=Evidence(
                file_url="https://example.com/app.js",
                file_hash="h",
                line=index + 1,
            ),
            extracted_value=secret,
            masked_value="[MASKED]",
        ))
    report = Report(id="report-many-secrets", job_id="job-1", findings=findings)
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)

    replacements = projector._secret_replacements(report)
    assert not isinstance(replacements, tuple)
    indexed_secrets = secrets + [secret.lower() for secret in secrets]
    assert len(replacements._patterns) == len(indexed_secrets)
    assert len(replacements._transitions) <= 1 + sum(map(len, indexed_secrets))
    replaced = replacements.replace(f"{secrets[0]}|{secrets[-1]}")
    assert replaced == "[MASKED]|[MASKED]"

    payload = projector.project(report, page_kind="findings", limit=1).model_dump_json()
    assert secrets[0] not in payload
    assert secrets[-1] not in payload


def test_public_secret_index_handles_overlap_untrusted_masks_and_reconstruction() -> None:
    def finding(raw: str, masked: str) -> Finding:
        return Finding(
            rule_id="secret",
            category=Category.SECRET,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title="Secret",
            evidence=Evidence(file_url="https://example.com/app.js", file_hash="h", line=1),
            extracted_value=raw,
            masked_value=masked,
        )

    projector = PublicReportProjector(b"k" * 32)
    overlap = projector._secret_replacements(Report(findings=[
        finding("abcd", "MASK-LONG"),
        finding("bc", "MASK-SHORT"),
        finding("X", "abcd"),
    ]))
    assert not isinstance(overlap, tuple)
    projected = overlap.replace("zabcd X tail")
    assert projected == "z***redacted*** ***redacted*** tail"
    assert not overlap.contains(projected)

    reconstruction = projector._secret_replacements(Report(findings=[
        finding("ab", "MASK-AB"),
        finding("X", "a"),
    ]))
    assert not isinstance(reconstruction, tuple)
    assert reconstruction.replace("Xb") == "b"

    marker_collision = projector._secret_replacements(Report(findings=[
        finding("redacted", "MASK"),
        finding("X", "redacted"),
    ]))
    assert not isinstance(marker_collision, tuple)
    assert marker_collision.replace("X") == ""


@pytest.mark.parametrize(
    ("category", "extracted_value", "masked_value", "canary"),
    (
        (
            Category.ENDPOINT,
            "/api/items",
            "UNTRUSTED_NON_SECRET_MASK_7f9a2d91",
            "UNTRUSTED_NON_SECRET_MASK_7f9a2d91",
        ),
        (
            Category.SECRET,
            "",
            "UNTRUSTED_EMPTY_SECRET_MASK_7f9a2d91",
            "UNTRUSTED_EMPTY_SECRET_MASK_7f9a2d91",
        ),
        (
            Category.ENDPOINT,
            "ABCD********WXYZ",
            None,
            "ABCD********WXYZ",
        ),
    ),
)
def test_public_projection_never_trusts_unproven_mask_fields_or_shapes(
    category: Category,
    extracted_value: str,
    masked_value: str | None,
    canary: str,
) -> None:
    finding = Finding(
        id="public-unproven-mask",
        rule_id="public.unproven-mask",
        category=category,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title=f"Finding {canary}",
        evidence=Evidence(
            file_url="https://example.test/app.js",
            file_hash="f" * 64,
            line=1,
        ),
        extracted_value=extracted_value,
        masked_value=masked_value,
    )
    report = Report(
        id="public-unproven-mask-report",
        job_id="public-unproven-mask-job",
        findings=[finding],
    )
    projector = PublicReportProjector(b"k" * 32)
    direct = projector.project(report, page_kind="findings", limit=1)
    prepared = projector.prepare_report(report)
    from_prepared = projector.project_prepared(
        prepared,
        page_kind="findings",
        limit=1,
    )
    bounded = projector.prepare_report(
        report,
        limits=PublicProjectionLimits(
            max_items=10,
            max_bytes=1_000_000,
            max_secret_patterns=100,
            max_secret_pattern_bytes=100_000,
        ),
    )
    payload = b"\n".join(
        (
            direct.model_dump_json().encode(),
            from_prepared.model_dump_json().encode(),
            prepared._header,
            *prepared._findings,
            bounded._header,
            *bounded._findings,
        )
    )

    assert canary.encode() not in payload


def test_public_header_and_nested_collections_are_bounded() -> None:
    count = 10_000
    report = Report(
        seed_urls=[f"file:///C:/Users/alice/project/{index}.js" for index in range(count)],
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=[
                CompletenessIssue(
                    code="cap",
                    stage="analyze",
                    message=f"issue {index}",
                    affected_count=1,
                )
                for index in range(count)
            ],
        ),
        clusters=[Cluster(
            name="large",
            finding_ids=[f"finding-{index}" for index in range(count)],
        )],
    )
    page = PublicReportProjector(b"k" * 32).project(report, page_kind="clusters", limit=1)
    assert page.target_count == count and len(page.targets) == 100 and page.targets_truncated
    assert page.completeness.issue_count == count
    assert len(page.completeness.issues) == 100 and page.completeness.issues_truncated
    assert page.clusters[0].finding_count == count
    assert len(page.clusters[0].finding_ids) == 100
    assert page.clusters[0].finding_ids_truncated
    assert len(page.model_dump_json()) < 150_000


@pytest.mark.parametrize(
    "page_kind",
    ["findings", "assets", "correlations", "clusters"],
)
def test_paginated_page_union_matches_full_public_projection(page_kind: str) -> None:
    report = _report(count=7)
    report.assets = [
        report.assets[0].model_copy(
            deep=True,
            update={"id": f"asset-{index}", "url": f"https://example.com/{index}.js"},
        )
        for index in range(5)
    ]
    report.correlations = [
        report.correlations[0].model_copy(
            deep=True,
            update={"id": f"correlation-{index}"},
        )
        for index in range(5)
    ]
    report.clusters = [
        report.clusters[0].model_copy(
            deep=True,
            update={"id": f"cluster-{index}", "name": f"Cluster {index}"},
        )
        for index in range(5)
    ]
    report.compute_summary()
    projector = PublicReportProjector(b"k" * 32)
    full = projector.project(report, page_kind=page_kind, limit=100, principal_id="alice")
    expected = [item.model_dump(mode="json") for item in getattr(full, page_kind)]
    observed: list[dict[str, object]] = []
    cursor = None
    header_signature = None
    while True:
        page = projector.project(
            report,
            page_kind=page_kind,
            limit=2,
            cursor=cursor,
            principal_id="alice",
        )
        current_header = (
            page.report_id,
            page.job_id,
            page.revision,
            page.summary,
            page.completeness,
        )
        header_signature = header_signature or current_header
        assert current_header == header_signature
        assert page.page_total == len(getattr(report, page_kind))
        assert page.page_offset == len(observed)
        assert page.page_count == len(getattr(page, page_kind))
        assert page.page_truncated is (page.next_cursor is not None)
        observed.extend(item.model_dump(mode="json") for item in getattr(page, page_kind))
        cursor = page.next_cursor
        if cursor is None:
            break

    assert observed == expected


@pytest.mark.parametrize("page_kind", ["findings", "assets", "correlations", "clusters"])
def test_prepared_public_pages_preserve_direct_dto_cursor_and_exact_weight(
    page_kind: str,
) -> None:
    report = _report(count=7)
    projector = PublicReportProjector(b"k" * 32)
    principal_id = "RAW_PUBLIC_PRINCIPAL_CANARY"
    prepared = projector.prepare_report(report, principal_id=principal_id)

    direct = projector.project(
        report,
        page_kind=page_kind,
        limit=2,
        principal_id=principal_id,
    )
    from_prepared = projector.project_prepared(
        prepared,
        page_kind=page_kind,
        limit=2,
    )

    assert from_prepared.model_dump(mode="json") == direct.model_dump(mode="json")
    assert from_prepared.next_cursor == direct.next_cursor
    if direct.next_cursor is not None:
        direct_next = projector.project(
            report,
            page_kind=page_kind,
            limit=2,
            cursor=direct.next_cursor,
            principal_id=principal_id,
        )
        prepared_next = projector.project_prepared(
            prepared,
            page_kind=page_kind,
            limit=2,
            cursor=from_prepared.next_cursor,
        )
        assert prepared_next.model_dump(mode="json") == direct_next.model_dump(mode="json")

    retained = (
        prepared._header,
        *prepared._findings,
        *prepared._assets,
        *prepared._correlations,
        *prepared._clusters,
    )
    assert not hasattr(prepared, "__dict__")
    assert all(isinstance(item, bytes) for item in retained)
    assert prepared.estimated_items == sum(
        len(items)
        for items in (
            prepared._findings,
            prepared._assets,
            prepared._correlations,
            prepared._clusters,
        )
    )
    assert prepared.estimated_bytes == (
        sum(len(item) for item in retained)
        + len(projector._payload_bytes({
            "report_id": prepared.report_id,
            "revision": prepared.revision,
            "principal": prepared.principal_binding,
        }))
    )
    retained_blob = b"".join(retained)
    assert b"report-1" not in retained_blob
    assert b"sk_live_0123456789abcdefghij0123" not in retained_blob
    assert principal_id.encode() not in retained_blob
    assert principal_id not in repr(prepared)
    with pytest.raises(FrozenInstanceError):
        prepared.__setattr__("revision", "forged")

    if page_kind == "findings":
        from_prepared.findings[0].tags.append("caller-mutation")
        replay = projector.project_prepared(prepared, page_kind="findings", limit=2)
        assert "caller-mutation" not in replay.findings[0].tags


def test_prepared_public_revision_matches_the_pre_refactor_framing_exactly() -> None:
    report = _report(count=7)
    principal_id = "alice"
    signing_key = b"k" * 32
    projector = PublicReportProjector(signing_key)
    replacements = projector._secret_replacements(report)
    revision_key = hmac.new(
        signing_key,
        b"bundle-inspector-public-report-revision-key-v4\0",
        hashlib.sha256,
    ).digest()
    digest = hmac.new(
        revision_key,
        b"bundle-inspector-public-report-snapshot-v4\0",
        hashlib.sha256,
    )

    def hash_record(label: str, value: object) -> None:
        encoded_label = label.encode("ascii")
        encoded_value = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        digest.update(len(encoded_label).to_bytes(2, "big"))
        digest.update(encoded_label)
        digest.update(len(encoded_value).to_bytes(8, "big"))
        digest.update(encoded_value)

    hash_record("principal", principal_id)
    hash_record("header", projector._header_payload(report, replacements))
    hash_record("findings-count", len(report.findings))
    for finding in report.findings:
        hash_record("finding", projector._finding_payload(report, finding, replacements))
    hash_record("assets-count", len(report.assets))
    for asset in report.assets:
        hash_record("asset", projector._asset_payload(report, asset, replacements))
    hash_record("correlations-count", len(report.correlations))
    for correlation in report.correlations:
        hash_record(
            "correlation",
            projector._correlation_payload(report, correlation, replacements),
        )
    hash_record("clusters-count", len(report.clusters))
    for cluster in report.clusters:
        hash_record("cluster", projector._cluster_payload(report, cluster, replacements))

    prepared = projector.prepare_report(report, principal_id=principal_id)
    assert prepared.revision == digest.hexdigest()


def test_prepared_public_cursor_rejects_every_cross_context_and_stale_snapshot(
    monkeypatch,
) -> None:
    report = _report(count=7)
    projector = PublicReportProjector(b"k" * 32)
    prepared = projector.prepare_report(report, principal_id="alice")
    first = projector.project_prepared(prepared, page_kind="findings", limit=2)
    assert first.next_cursor is not None
    decoded = 0
    original_page_item = projector._project_prepared_item

    def count_page_item(page_kind: str, encoded: bytes):
        nonlocal decoded
        decoded += 1
        return original_page_item(page_kind, encoded)

    monkeypatch.setattr(projector, "_project_prepared_item", count_page_item)

    report.findings[0].title = "changed after snapshot preparation"
    changed = projector.prepare_report(report, principal_id="alice")
    other_principal = projector.prepare_report(report, principal_id="bob")
    for candidate, kind, limit in (
        (changed, "findings", 2),
        (other_principal, "findings", 2),
        (prepared, "assets", 2),
        (prepared, "findings", 3),
    ):
        with pytest.raises(CursorError):
            projector.project_prepared(
                candidate,
                page_kind=kind,
                limit=limit,
                cursor=first.next_cursor,
            )

    tampered = first.next_cursor[:-1] + ("A" if first.next_cursor[-1] != "A" else "B")
    with pytest.raises(CursorError):
        projector.project_prepared(
            prepared,
            page_kind="findings",
            limit=2,
            cursor=tampered,
        )
    with pytest.raises(CursorError):
        PublicReportProjector(b"x" * 32).project_prepared(
            prepared,
            page_kind="findings",
            limit=2,
            cursor=first.next_cursor,
        )
    assert decoded == 0

    stable = projector.project_prepared(
        prepared,
        page_kind="findings",
        limit=2,
        cursor=first.next_cursor,
    )
    assert stable.revision == first.revision
    assert decoded == stable.page_count == 2


def test_prepared_public_10k_full_drain_runs_one_prepare_and_limit_bounded_pages(
    monkeypatch,
) -> None:
    count = 10_000
    report = _report(count=count - 1)
    projector = PublicReportProjector(b"k" * 32)
    calls = {"replacement": 0, "revision": 0, "payload": 0, "page_item": 0}
    original_replacements = projector._secret_replacements
    original_revision = projector._revision_from_payloads
    original_payload = projector._finding_payload
    original_page_item = projector._project_prepared_item

    def count_replacements(current_report: Report):
        calls["replacement"] += 1
        return original_replacements(current_report)

    def count_revision(**kwargs):
        calls["revision"] += 1
        return original_revision(**kwargs)

    def count_payload(
        current_report: Report,
        current_finding: Finding,
        replacements=(),
    ):
        calls["payload"] += 1
        return original_payload(current_report, current_finding, replacements)

    def count_page_item(page_kind: str, encoded: bytes):
        calls["page_item"] += 1
        return original_page_item(page_kind, encoded)

    monkeypatch.setattr(projector, "_secret_replacements", count_replacements)
    monkeypatch.setattr(projector, "_revision_from_payloads", count_revision)
    monkeypatch.setattr(projector, "_finding_payload", count_payload)
    monkeypatch.setattr(projector, "_project_prepared_item", count_page_item)

    prepared = projector.prepare_report(report, principal_id="alice")
    assert calls == {
        "replacement": 1,
        "revision": 1,
        "payload": count,
        "page_item": 0,
    }

    observed: list[str] = []
    cursor: str | None = None
    limit = 97
    while True:
        before = calls["page_item"]
        page = projector.project_prepared(
            prepared,
            page_kind="findings",
            limit=limit,
            cursor=cursor,
        )
        assert calls["page_item"] - before == page.page_count <= limit
        observed.extend(item.id for item in page.findings)
        cursor = page.next_cursor
        if cursor is None:
            break

    assert len(observed) == len(set(observed)) == count
    assert calls == {
        "replacement": 1,
        "revision": 1,
        "payload": count,
        "page_item": count,
    }


def test_public_http_paths_are_opaque_for_plain_and_percent_encoded_canaries() -> None:
    secret = "CANARY_TENANT_ALICE_SK_live_1234567890123456"
    encoded = "%43%41%4E%41%52%59%5F%54%45%4E%41%4E%54"
    report = _report()
    report.seed_urls = [f"https://example.com/users/alice/{secret}/index.html"]
    report.assets[0].url = f"https://example.com/users/alice/{encoded}/app.js"
    report.findings[0].evidence.file_url = (
        f"https://example.com/users/alice/{secret}/app.js?token={secret}"
    )
    projector = PublicReportProjector(b"k" * 32)

    payload = json.dumps(
        {
            "finding": projector.project(report, page_kind="findings").model_dump(mode="json"),
            "asset": projector.project(report, page_kind="assets").model_dump(mode="json"),
        }
    )

    assert secret not in payload
    assert encoded not in payload
    assert "/users/alice/" not in payload
    assert "?token=" not in payload
    assert "/[resource]" in payload

    shared = f"https://example.com/users/alice/{secret}/shared.js?token={secret}"
    report.seed_urls = [shared]
    report.assets[0].url = shared
    report.findings[0].evidence.file_url = shared
    finding_page = projector.project(report, page_kind="findings")
    asset_page = projector.project(report, page_kind="assets")
    assert finding_page.targets[0] == finding_page.findings[0].evidence.uri
    assert finding_page.targets[0] == asset_page.assets[0].uri


def test_public_uri_path_tokens_do_not_preserve_candidate_equality() -> None:
    local_candidates = (
        "file:///C:/Users/alice/private/app.js",
        "file:///C:/Users/bob/private/app.js",
    )
    route_candidates = (
        "https://example.com/tenant/alice/private.js?token=one",
        "https://example.com/tenant/bob/private.js?token=two",
    )
    assert {sanitize_uri(value, public=True) for value in local_candidates} == {
        "[local-resource]"
    }
    assert {sanitize_uri(value, public=True) for value in route_candidates} == {
        "https://example.com/[resource]"
    }
    encoded = json.dumps(
        [
            *(sanitize_uri(value, public=True) for value in local_candidates),
            *(sanitize_uri(value, public=True) for value in route_candidates),
        ]
    )
    for candidate in (*local_candidates, *route_candidates):
        assert candidate not in encoded
        assert hashlib.sha256(candidate.encode()).hexdigest()[:16] not in encoded


def test_public_uri_redacts_token_hostnames_and_preserves_ipv6_netloc() -> None:
    token = "sk_live_0123456789abcdefghij0123"
    report = Report(seed_urls=[
        f"https://{token}.example.com/private.js",
        "https://[2001:db8::1]:8443/private.js?token=value",
    ])

    page = PublicReportProjector(b"k" * 32).project(report)

    assert token not in page.model_dump_json()
    assert page.targets[0] == "[invalid-uri]"
    assert page.targets[1].startswith("https://[2001:db8::1]:8443/")
    assert "?" not in page.targets[1]


def test_public_uri_rejects_encoded_hosts_and_never_encodes_discarded_surrogate_query() -> None:
    assert sanitize_uri("https://%73ecret.example/path", public=True) == "[invalid-uri]"
    assert sanitize_uri("https://example.com/?\ud800=value", public=True) == "https://example.com/"
    assert sanitize_uri("https://bücher.example/path", public=True).startswith(
        "https://xn--bcher-kva.example/"
    )
    assert "%3F=" in sanitize_uri("https://example.com/?\ud800=value", public=False)


@pytest.mark.parametrize("field", ["title", "description", "rule_id", "value_type"])
def test_public_text_normalizes_unpaired_surrogates_before_json(field: str) -> None:
    report = _report()
    setattr(report.findings[0], field, "before\ud800after")

    payload = PublicReportProjector(b"k" * 32).project(report, limit=1).model_dump_json()

    assert "before?after" in payload
    assert "\\ud800" not in payload.lower()


def test_public_projection_bounds_oversized_scalar_processing() -> None:
    oversized = "OVERSIZED_CANARY_" + "x" * 70_000
    report = _report()
    report.seed_urls = ["https://" + oversized + ".example.com/path"]
    report.findings[0].title = oversized
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[CompletenessIssue(
            code=oversized,
            stage="analyze",
            message=oversized,
            details={oversized: oversized},
        )],
    )

    page = PublicReportProjector(b"k" * 32).project(report, limit=1)

    assert oversized not in page.model_dump_json()
    assert page.targets == ["[oversized-uri]"]
    assert page.findings[0].title == "[oversized-redacted]"
    issue = page.completeness.issues[0]
    assert issue.code == "analysis_incomplete"
    assert issue.stage == "analyze"
    assert issue.message == "Analysis coverage was reduced (analysis_incomplete)"
    assert issue.details == {}


def test_public_completeness_drops_unallowlisted_diagnostic_credentials_and_paths() -> None:
    canaries = {
        "UNLISTED_CODE_PRIVATE_CANARY",
        "UNLISTED_STAGE_PRIVATE_CANARY",
        "opaque-private-authorization-canary",
        "opaque-private-nested-canary",
        "C:/Users/alice/private/project.js",
        "custom-rule-private-id",
    }
    report = _report()
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.COMPLETE,
        issues=[CompletenessIssue(
            code="UNLISTED_CODE_PRIVATE_CANARY",
            stage="UNLISTED_STAGE_PRIVATE_CANARY",
            message="Failure at C:/Users/alice/private/project.js",
            affected_count=2,
            details={
                "authorization": "opaque-private-authorization-canary",
                "nested": {"token": "opaque-private-nested-canary"},
                "rule_id": "custom-rule-private-id",
                "limit": 10,
                "partial_results": True,
            },
        )],
    )

    page = PublicReportProjector(b"k" * 32).project(report, limit=1)
    payload = page.model_dump_json()
    issue = page.completeness.issues[0]

    assert not any(canary in payload for canary in canaries)
    assert issue.code == "analysis_incomplete"
    assert issue.stage == "unknown"
    assert issue.message == "Analysis coverage was reduced (analysis_incomplete)"
    assert issue.details == {"limit": 10, "partial_results": True}
    assert page.completeness.status == "partial"
    assert page.completeness.is_complete is False


def test_revision_changes_when_same_asset_id_status_changes() -> None:
    report = _report()
    projector = PublicReportProjector(b"k" * 32)
    first = projector.project(report, page_kind="assets", limit=1)
    report.assets[0].status_code = 503
    second = projector.project(report, page_kind="assets", limit=1)

    assert first.assets[0].id == second.assets[0].id
    assert first.revision != second.revision


def test_public_projector_rejects_oversized_cursor_before_decoding() -> None:
    projector = PublicReportProjector(b"k" * 32)
    with pytest.raises(CursorError, match="malformed"):
        projector.project(_report(), cursor="A" * 4097)


@pytest.mark.parametrize("limit", [True, False, 0, 101, 1.5, "1"])
def test_public_projector_rejects_non_integer_or_out_of_range_limits(limit: object) -> None:
    with pytest.raises(ValueError, match="limit must be"):
        PublicReportProjector(b"k" * 32).project(_report(), limit=limit)  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_public_fastmcp_page_limits_are_nominally_strict(tmp_path) -> None:
    from mcp.shared.memory import create_connected_server_and_client_session

    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    await FindingStore(tmp_path / "job-1").store_report(_report())
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")

    async with create_connected_server_and_client_session(create_server(service)) as client:
        tools = await client.list_tools()
        by_name = {tool.name: tool for tool in tools.tools}
        for name in ("list_jobs", "get_report_page"):
            limit_schema = by_name[name].inputSchema["properties"]["limit"]
            assert limit_schema["type"] == "integer"
            assert limit_schema["minimum"] == 1
            assert limit_schema["maximum"] == 100
            assert limit_schema["default"] == 50

        invalid_limits: tuple[object, ...] = (True, False, "1", 1.0, 1.5, 0, 101)
        for invalid_limit in invalid_limits:
            listed = await client.call_tool("list_jobs", {"limit": invalid_limit})
            assert listed.isError, f"list_jobs accepted {invalid_limit!r}"
            report = await client.call_tool(
                "get_report_page",
                {"job_id": public_job_id, "limit": invalid_limit},
            )
            assert report.isError, f"get_report_page accepted {invalid_limit!r}"

        for valid_limit in (1, 100):
            assert not (await client.call_tool("list_jobs", {"limit": valid_limit})).isError
            assert not (
                await client.call_tool(
                    "get_report_page",
                    {"job_id": public_job_id, "limit": valid_limit},
                )
            ).isError
        assert not (await client.call_tool("list_jobs", {})).isError
        assert not (
            await client.call_tool("get_report_page", {"job_id": public_job_id})
        ).isError


@pytest.mark.asyncio
async def test_mcp_in_memory_protocol_is_public_read_only_and_cache_immutable(tmp_path) -> None:
    from mcp.shared.memory import create_connected_server_and_client_session

    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report()
    report.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[CompletenessIssue(
            code="SERVICE_PRIVATE_CODE_CANARY",
            stage="SERVICE_PRIVATE_STAGE_CANARY",
            message="SERVICE_PRIVATE_MESSAGE_CANARY",
            details={"diagnostic": "SERVICE_PRIVATE_DETAIL_CANARY", "limit": 7},
        )],
    )
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)
    server = create_server(service)
    before = _tree_hash(tmp_path)

    async with create_connected_server_and_client_session(server) as client:
        tools = await client.list_tools()
        tool_names = {tool.name for tool in tools.tools}
        assert tool_names == {"list_jobs", "get_report_page", "get_job_status"}
        listed = await client.call_tool("list_jobs", {"limit": 10})
        listed_payload = _decode_tool_result(listed)
        assert listed_payload["schema_version"] == PUBLIC_PROJECTION_SCHEMA_VERSION
        _assert_public_revision(listed_payload["revision"])
        assert listed_payload["page_total"] == 1
        assert listed_payload["page_offset"] == 0
        assert listed_payload["page_count"] == 1
        assert listed_payload["page_truncated"] is False
        public_job_id = listed_payload["jobs"][0]["job_id"]
        assert (
            listed_payload["jobs"][0]["schema_version"]
            == PUBLIC_PROJECTION_SCHEMA_VERSION
        )
        assert public_job_id != "job-1"
        templates = await client.list_resource_templates()
        assert len(templates.resourceTemplates) == 1
        template = templates.resourceTemplates[0]
        assert template.uriTemplate == "bundleinspector://jobs/{job_id}"
        assert template.mimeType == "application/json"
        status = await client.call_tool("get_job_status", {"job_id": public_job_id})
        status_payload = _decode_tool_result(status)
        assert status_payload["schema_version"] == PUBLIC_PROJECTION_SCHEMA_VERSION
        resource = await client.read_resource(
            f"bundleinspector://jobs/{public_job_id}"
        )
        assert len(resource.contents) == 1
        resource_content = resource.contents[0]
        assert hasattr(resource_content, "text")
        assert resource_content.mimeType == "application/json"
        resource_payload = json.loads(resource_content.text)
        assert resource_payload == status_payload
        assert resource_payload["job_id"] == public_job_id
        encoded_resource = json.dumps(resource_payload, sort_keys=True)
        assert "job-1" not in _leak_surface(resource_payload)
        assert "sk_live_" not in encoded_resource
        assert "SERVICE_PRIVATE_" not in encoded_resource
        with pytest.raises(McpError) as raw_error:
            await client.read_resource("bundleinspector://jobs/job-1")
        assert "job-1" not in str(raw_error.value)
        result = await client.call_tool("get_report_page", {
            "job_id": public_job_id,
            "page_kind": "findings",
            "limit": 2,
        })
        assert not result.isError
        text = "".join(item.text for item in result.content if hasattr(item, "text"))
        assert "sk_live_" not in text
        assert "SERVICE_PRIVATE_" not in text
        decoded = _decode_tool_result(result)
        assert decoded["schema_version"] == PUBLIC_PROJECTION_SCHEMA_VERSION
        _assert_public_revision(decoded["revision"])
        assert decoded["page_kind"] == "findings"
        assert decoded["page_total"] == len(report.findings)
        assert decoded["page_offset"] == 0
        assert decoded["page_count"] == 2
        assert decoded["page_truncated"] is True
        assert decoded["completeness"]["issues"][0]["details"] == {"limit": 7}
        assert "config" not in decoded and "errors" not in decoded
        assert "snippet" not in json.dumps(decoded)

    assert _tree_hash(tmp_path) == before


@pytest.mark.asyncio
async def test_public_job_status_omits_queue_name_and_error_canaries(tmp_path) -> None:
    queue = JobQueue(max_concurrent=1)
    job = await queue.add("https://example.com/?token=QUEUE_NAME_CANARY")
    job.status = JobStatus.FAILED
    job.error = "Authorization: Bearer QUEUE_ERROR_CANARY"
    repository = JobRepository(tmp_path)
    repository.register_owner(job.id, "local")
    service = MCPService(repository, queue=queue)
    public_job_id = (await service.list_jobs(limit=1))["jobs"][0]["job_id"]
    payload = await service.get_job_status(str(public_job_id))
    encoded = json.dumps(payload)
    assert "QUEUE_NAME_CANARY" not in encoded
    assert "QUEUE_ERROR_CANARY" not in encoded
    assert "name" not in payload and "error" not in payload
    assert payload["job_id"] != job.id
    assert payload["status_source"] == "queue"
    assert set(payload) == {
        "schema_version",
        "job_id",
        "status",
        "status_source",
        "completeness_status",
        "created_at",
        "started_at",
        "completed_at",
    }
    assert not hasattr(service, "cancel_job")
    assert not hasattr(service, "queue")

    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_job_status(job.id)


@pytest.mark.asyncio
async def test_missing_and_unauthorized_mcp_errors_are_indistinguishable(tmp_path) -> None:
    from mcp.shared.memory import create_connected_server_and_client_session

    repository = JobRepository(tmp_path)
    repository.register_owner("unauthorized-canary", "alice")
    server = create_server(MCPService(repository, principal_id="local"))
    async with create_connected_server_and_client_session(server) as client:
        unauthorized = await client.call_tool(
            "get_job_status",
            {"job_id": "UNAUTHORIZED_CANARY"},
        )
        missing = await client.call_tool("get_job_status", {"job_id": "MISSING_CANARY"})
    unauthorized_text = "".join(
        item.text for item in unauthorized.content if hasattr(item, "text")
    )
    missing_text = "".join(item.text for item in missing.content if hasattr(item, "text"))
    assert unauthorized.isError and missing.isError
    assert unauthorized_text == missing_text
    assert "UNAUTHORIZED_CANARY" not in unauthorized_text
    assert "MISSING_CANARY" not in missing_text


@pytest.mark.asyncio
async def test_public_fastmcp_normalizes_job_enumeration_errors_without_path_disclosure(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from mcp.shared.memory import create_connected_server_and_client_session

    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    await FindingStore(tmp_path / "job-1").store_report(_report())
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    private_path = "C:/PRIVATE_PATH_CANARY/cache"

    def fail_enumeration(_principal_id: str) -> list[str]:
        raise OSError(private_path)

    monkeypatch.setattr(repository, "list_job_ids", fail_enumeration)
    async with create_connected_server_and_client_session(create_server(service)) as client:
        results = (
            await client.call_tool("list_jobs", {"limit": 1}),
            await client.call_tool("get_job_status", {"job_id": public_job_id}),
            await client.call_tool(
                "get_report_page",
                {"job_id": public_job_id, "page_kind": "findings", "limit": 1},
            ),
        )

    for result in results:
        text = "".join(item.text for item in result.content if hasattr(item, "text"))
        assert result.isError
        assert "resource unavailable" in text
        assert "PRIVATE_PATH_CANARY" not in text
        assert private_path not in text


@pytest.mark.asyncio
@pytest.mark.parametrize("error_type", [OSError, ValueError])
async def test_public_fastmcp_normalizes_queue_read_errors_without_path_disclosure(
    tmp_path,
    error_type: type[OSError] | type[ValueError],
) -> None:
    from mcp.shared.memory import create_connected_server_and_client_session

    private_path = "C:/QUEUE_PRIVATE_PATH_CANARY/state"

    class BrokenQueue:
        def get_job(self, _job_id: str) -> Job | None:
            raise error_type(private_path)

    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    service = MCPService(repository, queue=BrokenQueue())
    public_job_id = service._public_id("job", "job-1")

    with pytest.raises(PublicResourceUnavailable, match="^resource unavailable$") as list_error:
        await service.list_jobs(limit=1)
    with pytest.raises(PublicResourceUnavailable, match="^resource unavailable$") as status_error:
        await service.get_job_status(public_job_id)
    for error in (list_error.value, status_error.value):
        assert error.__cause__ is None
        assert error.__suppress_context__ is True
        assert "QUEUE_PRIVATE_PATH_CANARY" not in str(error)
        assert private_path not in str(error)

    async with create_connected_server_and_client_session(create_server(service)) as client:
        results = (
            await client.call_tool("list_jobs", {"limit": 1}),
            await client.call_tool("get_job_status", {"job_id": public_job_id}),
        )

    for result in results:
        text = "".join(item.text for item in result.content if hasattr(item, "text"))
        assert result.isError
        assert "resource unavailable" in text
        assert "QUEUE_PRIVATE_PATH_CANARY" not in text
        assert private_path not in text


@pytest.mark.asyncio
@pytest.mark.parametrize("error_type", [OSError, ValueError])
async def test_public_fastmcp_propagates_second_queue_read_failure_without_poisoning(
    tmp_path,
    error_type: type[OSError] | type[ValueError],
) -> None:
    from mcp.shared.memory import create_connected_server_and_client_session

    private_path = "C:/QUEUE_SECOND_READ_PRIVATE_CANARY/state"

    class FailSecondReadQueue:
        def __init__(self) -> None:
            self.calls = 0

        def get_job(self, _job_id: str) -> Job | None:
            self.calls += 1
            if self.calls == 2:
                raise error_type(private_path)
            return None

    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    await FindingStore(tmp_path / "job-1").store_report(_report(count=1))
    queue = FailSecondReadQueue()
    service = MCPService(repository, queue=queue)

    async with create_connected_server_and_client_session(create_server(service)) as client:
        failed = await client.call_tool("list_jobs", {"limit": 1})
        assert failed.isError
        failed_text = "".join(
            item.text for item in failed.content if hasattr(item, "text")
        )
        assert "resource unavailable" in failed_text
        assert "QUEUE_SECOND_READ_PRIVATE_CANARY" not in failed_text
        assert private_path not in failed_text
        assert queue.calls == 2
        assert service._snapshot_cache.entry_count == 0
        assert service._snapshot_cache.estimated_items == 0
        assert service._snapshot_cache.estimated_bytes == 0
        assert service._jobs_cache_key is None

        recovered = await client.call_tool("list_jobs", {"limit": 1})

    assert not recovered.isError
    payload = _decode_tool_result(recovered)
    assert payload["page_total"] == 1
    assert payload["page_count"] == 1
    assert payload["jobs"][0]["status"] == "completed"
    assert queue.calls == 5
    assert service._snapshot_cache.entry_count == 1
    assert service._snapshot_cache.estimated_items == 1
    assert service._jobs_cache_key is not None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "error_type",
    [asyncio.CancelledError, SystemExit, GeneratorExit],
)
async def test_public_queue_read_preserves_cancellation_and_control_exceptions(
    tmp_path,
    error_type: type[BaseException],
) -> None:
    class ControlQueue:
        def get_job(self, _job_id: str) -> Job | None:
            raise error_type()

    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    service = MCPService(repository, queue=ControlQueue())

    with pytest.raises(error_type):
        await service.list_jobs(limit=1)

    assert service._snapshot_cache.entry_count == 0
    assert service._jobs_cache_key is None


@pytest.mark.asyncio
async def test_public_job_snapshot_still_omits_owner_revoked_after_marker(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("revoked-after-marker", "local")
    report = _report(count=1)
    report.id = "revoked-after-marker-report"
    report.job_id = "revoked-after-marker"
    await FindingStore(tmp_path / "revoked-after-marker").store_report(report)
    service = MCPService(repository)
    original_marker = service._public_job_marker
    marker_calls = 0

    async def revoke_after_marker(raw_job_id: str):
        nonlocal marker_calls
        marker = await original_marker(raw_job_id)
        marker_calls += 1
        if marker_calls == 1:
            (tmp_path / raw_job_id / ".owner").write_text(
                "other",
                encoding="utf-8",
            )
        return marker

    monkeypatch.setattr(service, "_public_job_marker", revoke_after_marker)
    page = await service.list_jobs(limit=1)

    assert marker_calls == 1
    assert page["page_total"] == 0
    assert page["page_count"] == 0
    assert page["jobs"] == []
    assert "revoked-after-marker" not in json.dumps(page)


@pytest.mark.asyncio
async def test_public_report_drain_resolves_large_job_and_report_sets_once(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report(count=2)
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    public_report_id = service._public_id("report", report.id)
    raw_job_ids = [f"decoy-job-{index:05d}" for index in range(9_999)] + ["job-1"]
    raw_report_ids = [
        f"decoy-report-{index:05d}" for index in range(9_999)
    ] + [report.id]
    calls = {"job_lists": 0, "report_lists": 0, "job_hmacs": 0, "report_hmacs": 0}

    def list_job_ids(_principal_id: str) -> list[str]:
        calls["job_lists"] += 1
        return raw_job_ids

    async def list_report_ids(_raw_job_id: str, _principal_id: str) -> list[str]:
        calls["report_lists"] += 1
        return raw_report_ids

    original_public_id = service._public_id

    def counted_public_id(kind: str, raw_id: str) -> str:
        if kind == "job":
            calls["job_hmacs"] += 1
        elif kind == "report":
            calls["report_hmacs"] += 1
        return original_public_id(kind, raw_id)

    monkeypatch.setattr(repository, "list_job_ids", list_job_ids)
    monkeypatch.setattr(repository, "list_report_ids", list_report_ids)
    monkeypatch.setattr(service, "_public_id", counted_public_id)

    first = await service.get_report_page(
        public_job_id,
        report_id=public_report_id,
        limit=1,
    )
    assert first["next_cursor"] is not None
    second = await service.get_report_page(
        public_job_id,
        report_id=public_report_id,
        limit=1,
        cursor=str(first["next_cursor"]),
    )

    assert second["page_offset"] == 1
    assert calls == {
        "job_lists": 1,
        "report_lists": 1,
        "job_hmacs": 10_001,
        "report_hmacs": 10_001,
    }


@pytest.mark.asyncio
async def test_public_exact_report_resolution_is_singleflight_per_selector(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report(count=2)
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    public_report_id = service._public_id("report", report.id)
    original_jobs = repository.list_job_ids
    original_reports = repository.list_report_ids
    calls = {"jobs": 0, "reports": 0}

    def list_jobs(principal_id: str) -> list[str]:
        calls["jobs"] += 1
        return original_jobs(principal_id)

    async def yielding_reports(raw_job_id: str, principal_id: str) -> list[str]:
        calls["reports"] += 1
        report_ids = await original_reports(raw_job_id, principal_id)
        await asyncio.sleep(0.05)
        return report_ids

    monkeypatch.setattr(repository, "list_job_ids", list_jobs)
    monkeypatch.setattr(repository, "list_report_ids", yielding_reports)
    pages = await asyncio.gather(*(
        service.get_report_page(
            public_job_id,
            report_id=public_report_id,
            limit=1,
        )
        for _index in range(12)
    ))

    assert calls == {"jobs": 1, "reports": 1}
    assert len({str(page["revision"]) for page in pages}) == 1
    assert all(page["job_id"] == public_job_id for page in pages)
    assert len(service._resolution_build_locks) == 0


@pytest.mark.asyncio
async def test_public_resolution_singleflight_does_not_block_distinct_selectors(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    service = MCPService(repository)
    selectors: list[tuple[str, str]] = []
    for raw_job_id in ("job-a", "job-b"):
        repository.register_owner(raw_job_id, "local")
        report = _report(count=2)
        report.job_id = raw_job_id
        report.id = f"report-{raw_job_id}"
        await FindingStore(tmp_path / raw_job_id).store_report(report)
        selectors.append((
            service._public_id("job", raw_job_id),
            service._public_id("report", report.id),
        ))
    original_reports = repository.list_report_ids
    entered: set[str] = set()
    both_entered = asyncio.Event()
    release = asyncio.Event()

    async def gated_reports(raw_job_id: str, principal_id: str) -> list[str]:
        report_ids = await original_reports(raw_job_id, principal_id)
        entered.add(raw_job_id)
        if len(entered) == 2:
            both_entered.set()
        await release.wait()
        return report_ids

    monkeypatch.setattr(repository, "list_report_ids", gated_reports)
    tasks = [
        asyncio.create_task(
            service.get_report_page(job_id, report_id=report_id, limit=1)
        )
        for job_id, report_id in selectors
    ]
    await asyncio.wait_for(both_entered.wait(), timeout=2)
    release.set()
    pages = await asyncio.gather(*tasks)

    assert entered == {"job-a", "job-b"}
    assert {str(page["job_id"]) for page in pages} == {
        job_id for job_id, _report_id in selectors
    }
    assert len(service._resolution_build_locks) == 0


@pytest.mark.asyncio
async def test_public_resolution_singleflight_retries_after_builder_error(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report(count=2)
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    public_report_id = service._public_id("report", report.id)
    original_reports = repository.list_report_ids
    calls = 0

    async def fail_first(raw_job_id: str, principal_id: str) -> list[str]:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.05)
        if calls == 1:
            raise OSError("C:/RESOLUTION_BUILD_PRIVATE_CANARY/cache")
        return await original_reports(raw_job_id, principal_id)

    monkeypatch.setattr(repository, "list_report_ids", fail_first)
    results = await asyncio.gather(
        service.get_report_page(
            public_job_id,
            report_id=public_report_id,
            limit=1,
        ),
        service.get_report_page(
            public_job_id,
            report_id=public_report_id,
            limit=1,
        ),
        return_exceptions=True,
    )

    errors = [result for result in results if isinstance(result, BaseException)]
    pages = [result for result in results if isinstance(result, dict)]
    assert len(errors) == 1
    assert isinstance(errors[0], PublicResourceUnavailable)
    assert "RESOLUTION_BUILD_PRIVATE_CANARY" not in str(errors[0])
    assert len(pages) == 1 and pages[0]["job_id"] == public_job_id
    assert calls == 2
    del errors, results
    await asyncio.sleep(0)
    gc.collect()
    assert len(service._resolution_build_locks) == 0


@pytest.mark.asyncio
async def test_public_resolution_singleflight_recovers_after_builder_cancellation(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report(count=2)
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    public_report_id = service._public_id("report", report.id)
    original_reports = repository.list_report_ids
    first_started = asyncio.Event()
    hold_first = asyncio.Event()
    calls = 0

    async def cancellable_reports(raw_job_id: str, principal_id: str) -> list[str]:
        nonlocal calls
        calls += 1
        if calls == 1:
            first_started.set()
            await hold_first.wait()
        return await original_reports(raw_job_id, principal_id)

    monkeypatch.setattr(repository, "list_report_ids", cancellable_reports)
    first = asyncio.create_task(
        service.get_report_page(
            public_job_id,
            report_id=public_report_id,
            limit=1,
        )
    )
    await asyncio.wait_for(first_started.wait(), timeout=2)
    waiter = asyncio.create_task(
        service.get_report_page(
            public_job_id,
            report_id=public_report_id,
            limit=1,
        )
    )
    await asyncio.sleep(0)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    page = await asyncio.wait_for(waiter, timeout=2)

    assert page["job_id"] == public_job_id
    assert calls == 2
    assert service._resolution_cache.entry_count == 1
    del first, waiter
    await asyncio.sleep(0)
    gc.collect()
    assert len(service._resolution_build_locks) == 0


@pytest.mark.asyncio
async def test_public_explicit_resolution_cache_is_one_entry_and_raw_free(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_job_id = "resolution-raw-job-canary"
    raw_report_id = "resolution-raw-report-canary"
    repository = JobRepository(tmp_path)
    repository.register_owner(raw_job_id, "local")
    report = _report(count=2)
    report.job_id = raw_job_id
    report.id = raw_report_id
    await FindingStore(tmp_path / raw_job_id).store_report(report)
    service = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=100,
            max_bytes=1_000_000,
        ),
    )
    public_job_id = service._public_id("job", raw_job_id)
    public_report_id = service._public_id("report", raw_report_id)
    original_jobs = repository.list_job_ids
    original_reports = repository.list_report_ids
    calls = {"jobs": 0, "reports": 0}

    def list_jobs(principal_id: str) -> list[str]:
        calls["jobs"] += 1
        return original_jobs(principal_id)

    async def list_reports(raw_job: str, principal_id: str) -> list[str]:
        calls["reports"] += 1
        return await original_reports(raw_job, principal_id)

    monkeypatch.setattr(repository, "list_job_ids", list_jobs)
    monkeypatch.setattr(repository, "list_report_ids", list_reports)
    first = await service.get_report_page(
        public_job_id,
        report_id=public_report_id,
        limit=1,
    )
    await service.get_report_page(
        public_job_id,
        report_id=public_report_id,
        limit=1,
        cursor=str(first["next_cursor"]),
    )

    cache_key = service._resolution_selector_key(
        selector_kind="report",
        public_job_id=public_job_id,
        public_report_id=public_report_id,
        principal_id="local",
    )
    binding = service._resolution_cache.get(cache_key)
    assert binding is not None
    retained = (
        cache_key.encode("ascii")
        + binding._sealed_job_id
        + (binding._sealed_report_id or b"")
        + repr(binding).encode("utf-8")
    )
    assert calls == {"jobs": 1, "reports": 1}
    assert service._resolution_cache.entry_count == 1
    assert raw_job_id.encode("utf-8") not in retained
    assert raw_report_id.encode("utf-8") not in retained


@pytest.mark.asyncio
@pytest.mark.parametrize("tamper_mode", ["job", "report", "swap"])
async def test_public_resolution_cache_tamper_fails_closed(
    tmp_path,
    tamper_mode: str,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report(count=2)
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    public_report_id = service._public_id("report", report.id)
    first = await service.get_report_page(
        public_job_id,
        report_id=public_report_id,
        limit=1,
    )
    cache_key = service._resolution_selector_key(
        selector_kind="report",
        public_job_id=public_job_id,
        public_report_id=public_report_id,
        principal_id="local",
    )
    binding = service._resolution_cache.get(cache_key)
    assert binding is not None and binding._sealed_report_id is not None
    if tamper_mode == "job":
        altered = replace(
            binding,
            _sealed_job_id=(
                binding._sealed_job_id[:-1]
                + bytes([binding._sealed_job_id[-1] ^ 1])
            ),
        )
    elif tamper_mode == "report":
        altered = replace(
            binding,
            _sealed_report_id=(
                binding._sealed_report_id[:-1]
                + bytes([binding._sealed_report_id[-1] ^ 1])
            ),
        )
    else:
        altered = replace(
            binding,
            _sealed_job_id=binding._sealed_report_id,
            _sealed_report_id=binding._sealed_job_id,
        )
    service._resolution_cache.put(
        cache_key,
        altered,
        estimated_items=1,
        estimated_bytes=(
            len(cache_key.encode("ascii"))
            + len(altered._sealed_job_id)
            + len(altered._sealed_report_id or b"")
        ),
    )

    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page(
            public_job_id,
            report_id=public_report_id,
            limit=1,
            cursor=str(first["next_cursor"]),
        )
    assert service._resolution_cache.get(cache_key) is None


@pytest.mark.asyncio
async def test_public_resolution_cache_wrong_value_type_fails_closed(tmp_path) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report(count=2)
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    public_report_id = service._public_id("report", report.id)
    first = await service.get_report_page(
        public_job_id,
        report_id=public_report_id,
        limit=1,
    )
    cache_key = service._resolution_selector_key(
        selector_kind="report",
        public_job_id=public_job_id,
        public_report_id=public_report_id,
        principal_id="local",
    )
    service._resolution_cache.put(
        cache_key,
        SimpleNamespace(_sealed_job_id=b"INVALID_TYPE_CANARY"),
        estimated_items=1,
        estimated_bytes=64,
    )

    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page(
            public_job_id,
            report_id=public_report_id,
            limit=1,
            cursor=str(first["next_cursor"]),
        )
    assert service._resolution_cache.get(cache_key) is None


@pytest.mark.asyncio
async def test_public_resolution_cache_rejects_cross_job_ciphertext_transplant(
    tmp_path,
) -> None:
    repository = JobRepository(tmp_path)
    shared_report_id = "shared-report"
    services: list[tuple[str, str, dict[str, object]]] = []
    service = MCPService(repository)
    for raw_job_id in ("job-a", "job-b"):
        repository.register_owner(raw_job_id, "local")
        report = _report(count=2)
        report.job_id = raw_job_id
        report.id = shared_report_id
        await FindingStore(tmp_path / raw_job_id).store_report(report)
        public_job_id = service._public_id("job", raw_job_id)
        public_report_id = service._public_id("report", shared_report_id)
        first = await service.get_report_page(
            public_job_id,
            report_id=public_report_id,
            limit=1,
        )
        services.append((public_job_id, public_report_id, first))

    first_job_id, public_report_id, _first_page = services[0]
    second_job_id, _same_report_id, second_page = services[1]
    first_key = service._resolution_selector_key(
        selector_kind="report",
        public_job_id=first_job_id,
        public_report_id=public_report_id,
        principal_id="local",
    )
    second_key = service._resolution_selector_key(
        selector_kind="report",
        public_job_id=second_job_id,
        public_report_id=public_report_id,
        principal_id="local",
    )
    first_binding = service._resolution_cache.get(first_key)
    assert first_binding is not None
    service._resolution_cache.put(
        second_key,
        first_binding,
        estimated_items=1,
        estimated_bytes=(
            len(second_key.encode("ascii"))
            + len(first_binding._sealed_job_id)
            + len(first_binding._sealed_report_id or b"")
        ),
    )

    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page(
            second_job_id,
            report_id=public_report_id,
            limit=1,
            cursor=str(second_page["next_cursor"]),
        )
    assert service._resolution_cache.get(second_key) is None


@pytest.mark.asyncio
async def test_public_resolution_cache_rechecks_revoked_owner(tmp_path) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report(count=2)
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    public_report_id = service._public_id("report", report.id)
    first = await service.get_report_page(
        public_job_id,
        report_id=public_report_id,
        limit=1,
    )
    (tmp_path / "job-1" / ".owner").write_text("other", encoding="utf-8")

    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page(
            public_job_id,
            report_id=public_report_id,
            limit=1,
            cursor=str(first["next_cursor"]),
        )
    cache_key = service._resolution_selector_key(
        selector_kind="report",
        public_job_id=public_job_id,
        public_report_id=public_report_id,
        principal_id="local",
    )
    assert service._resolution_cache.get(cache_key) is None
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_job_status(public_job_id)
    assert service._resolution_cache.entry_count == 0


@pytest.mark.asyncio
async def test_public_resolution_cache_bypasses_unfittable_binding_and_restarts(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    await FindingStore(tmp_path / "job-1").store_report(_report())
    original_list = repository.list_job_ids
    list_calls = 0

    def counted_list(principal_id: str) -> list[str]:
        nonlocal list_calls
        list_calls += 1
        return original_list(principal_id)

    monkeypatch.setattr(repository, "list_job_ids", counted_list)
    tiny = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=1,
            max_bytes=1,
        ),
    )
    public_job_id = tiny._public_id("job", "job-1")
    assert (await tiny.get_job_status(public_job_id))["job_id"] == public_job_id
    assert (await tiny.get_job_status(public_job_id))["job_id"] == public_job_id
    assert tiny._resolution_cache.entry_count == 0
    assert list_calls == 2

    normal = MCPService(repository)
    assert (await normal.get_job_status(public_job_id))["job_id"] == public_job_id
    assert (await normal.get_job_status(public_job_id))["job_id"] == public_job_id
    restarted_repository = JobRepository(tmp_path)
    restarted_original_list = restarted_repository.list_job_ids

    def restarted_list(principal_id: str) -> list[str]:
        nonlocal list_calls
        list_calls += 1
        return restarted_original_list(principal_id)

    monkeypatch.setattr(restarted_repository, "list_job_ids", restarted_list)
    restarted = MCPService(restarted_repository)
    assert (await restarted.get_job_status(public_job_id))["job_id"] == public_job_id
    assert (await restarted.get_job_status(public_job_id))["job_id"] == public_job_id
    assert list_calls == 4


@pytest.mark.asyncio
@pytest.mark.parametrize("selector_kind", ["job", "report"])
async def test_public_resolution_cache_rng_failure_serves_without_admission(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    selector_kind: str,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report(count=2)
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    public_report_id = service._public_id("report", report.id)

    def fail_rng(_size: int) -> bytes:
        raise OSError("C:/RNG_PRIVATE_CANARY/cache")

    monkeypatch.setattr(service_module.os, "urandom", fail_rng)
    if selector_kind == "job":
        payload = await service.get_job_status(public_job_id)
    else:
        payload = await service.get_report_page(
            public_job_id,
            report_id=public_report_id,
            limit=1,
        )

    assert payload["job_id"] == public_job_id
    assert "RNG_PRIVATE_CANARY" not in json.dumps(payload)
    assert service._resolution_cache.entry_count == 0


@pytest.mark.asyncio
async def test_public_report_resolution_rejects_principal_change_without_admission(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report(count=2)
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    public_report_id = service._public_id("report", report.id)
    original_list = repository.list_report_ids

    async def mutate_principal(raw_job_id: str, principal_id: str) -> list[str]:
        report_ids = await original_list(raw_job_id, principal_id)
        service.principal_id = "other"
        return report_ids

    monkeypatch.setattr(repository, "list_report_ids", mutate_principal)
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page(
            public_job_id,
            report_id=public_report_id,
            limit=1,
        )
    assert service._resolution_cache.entry_count == 0


@pytest.mark.asyncio
async def test_job_list_cursor_rejects_status_mutation(tmp_path) -> None:
    queue = JobQueue(max_concurrent=1)
    jobs = [await queue.add(f"job-{index}") for index in range(2)]
    repository = JobRepository(tmp_path)
    for job in jobs:
        repository.register_owner(job.id, "local")
    service = MCPService(repository, queue=queue)
    first = await service.list_jobs(limit=1)
    assert first["next_cursor"]
    jobs[0].status = JobStatus.RUNNING
    with pytest.raises(ValueError, match="revision"):
        await service.list_jobs(limit=1, cursor=str(first["next_cursor"]))


@pytest.mark.asyncio
async def test_job_list_cursor_uses_opaque_principal_binding(tmp_path) -> None:
    principal = "TENANT_CANARY_alice_93af"
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", principal)
    repository.register_owner("job-2", principal)
    service = MCPService(repository, principal_id=principal)

    first = await service.list_jobs(limit=1)

    assert first["next_cursor"] is not None
    cursor = str(first["next_cursor"])
    payload = _cursor_payload(cursor)
    assert principal not in cursor
    assert principal not in json.dumps(payload)
    assert "principal_id" not in payload
    assert str(payload["principal"]).startswith("principal-")
    assert payload["schema_version"] == PUBLIC_PROJECTION_SCHEMA_VERSION
    assert payload["kind"] == "jobs"
    second = await service.list_jobs(limit=1, cursor=cursor)
    assert len(second["jobs"]) == 1


@pytest.mark.asyncio
async def test_job_list_revision_is_keyed_principal_scoped_and_not_offline_verifiable(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    service = MCPService(repository, principal_id="alice")
    rows = {
        "password1": {
            "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
            "job_id": "job-opaque-1",
            "status": "queued",
            "status_source": "queue",
            "completeness_status": None,
            "created_at": "2026-07-19T00:00:00+00:00",
            "started_at": None,
            "completed_at": None,
        },
        "password2": {
            "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
            "job_id": "job-opaque-2",
            "status": "completed",
            "status_source": "queue",
            "completeness_status": None,
            "created_at": "2026-07-19T00:00:01+00:00",
            "started_at": None,
            "completed_at": "2026-07-19T00:00:02+00:00",
        },
    }
    monkeypatch.setattr(repository, "list_job_ids", lambda _principal: list(rows))

    async def fixed_status(raw_job_id: str) -> dict[str, object]:
        return rows[raw_job_id]

    monkeypatch.setattr(service, "_job_status", fixed_status)
    service._authenticated_snapshots = False
    alice = await service.list_jobs(limit=1)
    assert alice["schema_version"] == PUBLIC_PROJECTION_SCHEMA_VERSION
    _assert_public_revision(alice["revision"])
    assert alice["revision"] == (await service.list_jobs(limit=1))["revision"]
    assert alice["next_cursor"] is not None

    legacy = hashlib.sha256(b"bundle-inspector-public-jobs-v2\0")
    for row in rows.values():
        legacy_row = {key: value for key, value in row.items() if key != "schema_version"}
        encoded = json.dumps(
            legacy_row,
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
        legacy.update(len(encoded).to_bytes(8, "big"))
        legacy.update(encoded)
    legacy_revision = legacy.hexdigest()[:24]
    assert alice["revision"] != legacy_revision
    legacy_cursor = service._encode_cursor({
        "kind": "jobs",
        "revision": legacy_revision,
        "limit": 1,
        "principal": service._public_id("principal", service.principal_id),
        "offset": 1,
    })
    with pytest.raises(ValueError, match="revision") as legacy_error:
        await service.list_jobs(limit=1, cursor=legacy_cursor)
    assert "restart pagination without a cursor" in str(legacy_error.value)
    assert (await service.list_jobs(limit=1))["page_offset"] == 0

    service.principal_id = "bob"
    bob = await service.list_jobs(limit=1)
    assert bob["revision"] != alice["revision"]
    with pytest.raises(ValueError, match="revision"):
        await service.list_jobs(limit=1, cursor=str(alice["next_cursor"]))


@pytest.mark.asyncio
async def test_frozen_public_v1_job_cursor_is_rejected_by_v4_projection(tmp_path) -> None:
    (tmp_path / ".public-view-key").write_bytes(b"k" * 32)
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    repository.register_owner("job-2", "local")
    service = MCPService(repository)
    # Captured from the pre-change service's emitted first-page continuation.
    legacy_cursor = (
        "eyJraW5kIjoiam9icyIsImxpbWl0IjoxLCJvZmZzZXQiOjEsInByaW5jaXBh"
        "bCI6InByaW5jaXBhbC10UzdqZldtMjZsU2tjOWlmWnF1cWhvc2QiLCJyZXZp"
        "c2lvbiI6ImI3ZTFjNGIzODZhODZlODdhODkwMGQwNiJ90n2MzBKEsUNSYxpf"
        "FJPm_ALgVX73p_mTI6TiJSpD8rE"
    )
    assert _cursor_payload(legacy_cursor) == {
        "kind": "jobs",
        "revision": "b7e1c4b386a86e87a8900d06",
        "limit": 1,
        "principal": "principal-tS7jfWm26lSkc9ifZquqhosd",
        "offset": 1,
    }

    with pytest.raises(ValueError, match="revision") as legacy_error:
        await service.list_jobs(limit=1, cursor=legacy_cursor)
    assert "restart pagination without a cursor" in str(legacy_error.value)
    restarted = await service.list_jobs(limit=1)
    assert restarted["schema_version"] == PUBLIC_PROJECTION_SCHEMA_VERSION
    assert restarted["page_offset"] == 0


@pytest.mark.asyncio
async def test_raw_job_and_report_ids_are_never_accepted_by_public_service(tmp_path) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    await FindingStore(tmp_path / "job-1").store_report(_report())
    service = MCPService(repository)
    listed = await service.list_jobs(limit=1)
    public_job_id = str(listed["jobs"][0]["job_id"])
    public_report_id = str(
        (await service.get_report_page(public_job_id, limit=1))["report_id"]
    )

    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page("job-1", limit=1)
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page(public_job_id, report_id="report-1", limit=1)
    assert (
        await service.get_report_page(
            public_job_id,
            report_id=public_report_id,
            limit=1,
        )
    )["report_id"] == public_report_id


@pytest.mark.asyncio
async def test_mcp_rejects_oversized_cursors_and_malformed_ids_before_repository_work(
    tmp_path,
    monkeypatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    await FindingStore(tmp_path / "job-1").store_report(_report())
    service = MCPService(repository)
    public_job_id = str((await service.list_jobs(limit=1))["jobs"][0]["job_id"])
    calls = {"jobs": 0, "reports": 0}
    original_list_jobs = repository.list_job_ids

    def list_jobs(principal_id: str):
        calls["jobs"] += 1
        return original_list_jobs(principal_id)

    async def list_reports(_job_id: str, _principal_id: str):
        calls["reports"] += 1
        return ["report-1"]

    monkeypatch.setattr(repository, "list_job_ids", list_jobs)
    monkeypatch.setattr(repository, "list_report_ids", list_reports)

    with pytest.raises(ValueError, match="malformed"):
        await service.list_jobs(cursor="A" * 4097)
    with pytest.raises(ValueError, match="malformed"):
        await service.get_report_page(public_job_id, cursor="A" * 4097)
    with pytest.raises(PublicResourceUnavailable):
        await service.get_job_status("job-" + "A" * 25)
    assert calls == {"jobs": 0, "reports": 0}

    with pytest.raises(PublicResourceUnavailable):
        await service.get_report_page(public_job_id, report_id="report-short")
    assert calls == {"jobs": 0, "reports": 0}


@pytest.mark.asyncio
async def test_public_cursors_reject_known_invalid_context_before_all_io(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    (tmp_path / ".public-view-key").write_bytes(b"k" * 32)
    repository = JobRepository(tmp_path)
    for index in range(2):
        raw_job_id = f"job-{index + 1}"
        repository.register_owner(raw_job_id, "local")
        report = _report(count=3)
        report.id = f"report-{index + 1}"
        report.job_id = raw_job_id
        await FindingStore(tmp_path / raw_job_id).store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    public_report_id = service._public_id("report", "report-1")
    other_report_id = service._public_id("report", "report-2")
    listed = await service.list_jobs(limit=1)
    report_page = await service.get_report_page(public_job_id, limit=1)
    assert listed["next_cursor"] is not None
    assert report_page["next_cursor"] is not None

    list_state = _cursor_payload(str(listed["next_cursor"]))
    list_state["schema_version"] = 3
    report_state = _cursor_payload(str(report_page["next_cursor"]))
    report_state.update({"schema_version": 3, "kind": "report"})

    def signed_list(**changes: object) -> str:
        return service._encode_cursor({**list_state, **changes})

    def signed_report(**changes: object) -> str:
        return service.projector._encode_cursor({**report_state, **changes})

    def corrupt_signature(cursor: str) -> str:
        packed = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
        corrupted = packed[:-1] + bytes([packed[-1] ^ 1])
        return base64.urlsafe_b64encode(corrupted).rstrip(b"=").decode("ascii")

    legacy_job_cursor = (
        "eyJraW5kIjoiam9icyIsImxpbWl0IjoxLCJvZmZzZXQiOjEsInByaW5jaXBh"
        "bCI6InByaW5jaXBhbC10UzdqZldtMjZsU2tjOWlmWnF1cWhvc2QiLCJyZXZp"
        "c2lvbiI6ImI3ZTFjNGIzODZhODZlODdhODkwMGQwNiJ90n2MzBKEsUNSYxpf"
        "FJPm_ALgVX73p_mTI6TiJSpD8rE"
    )
    legacy_report_cursor = (
        "eyJsaW1pdCI6MSwib2Zmc2V0IjoxLCJwYWdlX2tpbmQiOiJmaW5kaW5ncyIs"
        "InByaW5jaXBhbCI6InByaW5jaXBhbC10UzdqZldtMjZsU2tjOWlmWnF1cWhv"
        "c2QiLCJyZXBvcnRfaWQiOiJyZXBvcnQtQ28tR184THN5RmVaSGJLRW1zN25x"
        "Y2xOIiwicmV2aXNpb24iOiI1ZmE5NGVhMDZkMDI2ODViMzZiOTk4M2QifYuR"
        "wPByJoj2Qv2A4Rd3Md-tTtgKBFQSiyvLaW1hMS6E"
    )
    calls = {"jobs": 0, "generation": 0, "snapshot": 0, "prepare": 0}
    original_jobs = repository.list_job_ids
    original_generation = repository.get_report_generation
    original_snapshot = repository.get_report_snapshot
    original_prepare = service.projector.prepare_report

    def counted_jobs(*args, **kwargs):
        calls["jobs"] += 1
        return original_jobs(*args, **kwargs)

    async def counted_generation(*args, **kwargs):
        calls["generation"] += 1
        return await original_generation(*args, **kwargs)

    async def counted_snapshot(*args, **kwargs):
        calls["snapshot"] += 1
        return await original_snapshot(*args, **kwargs)

    def counted_prepare(*args, **kwargs):
        calls["prepare"] += 1
        return original_prepare(*args, **kwargs)

    monkeypatch.setattr(repository, "list_job_ids", counted_jobs)
    monkeypatch.setattr(repository, "get_report_generation", counted_generation)
    monkeypatch.setattr(repository, "get_report_snapshot", counted_snapshot)
    monkeypatch.setattr(service.projector, "prepare_report", counted_prepare)

    list_cases = (
        "",
        "A",
        corrupt_signature(signed_list()),
        signed_list(kind="report"),
        signed_list(limit=2),
        signed_list(principal=service._public_id("principal", "other")),
        signed_list(schema_version=1),
        legacy_job_cursor,
    )
    for cursor in list_cases:
        service._discard_job_snapshot()
        calls.update(dict.fromkeys(calls, 0))
        with pytest.raises(ValueError):
            await service.list_jobs(limit=1, cursor=cursor)
        assert calls == {"jobs": 0, "generation": 0, "snapshot": 0, "prepare": 0}

    report_cases = (
        ("", None),
        ("A", None),
        (corrupt_signature(signed_report()), None),
        (signed_report(kind="jobs"), None),
        (signed_report(limit=2), None),
        (
            signed_report(principal=service._public_id("principal", "other")),
            None,
        ),
        (signed_report(schema_version=1), None),
        (signed_report(), other_report_id),
        (legacy_report_cursor, None),
    )
    for cursor, explicit_report_id in report_cases:
        calls.update(dict.fromkeys(calls, 0))
        with pytest.raises((CursorError, PublicResourceUnavailable)):
            await service.get_report_page(
                public_job_id,
                report_id=explicit_report_id,
                limit=1,
                cursor=cursor,
            )
        assert calls == {"jobs": 0, "generation": 0, "snapshot": 0, "prepare": 0}
    assert public_report_id == report_state["report_id"]


@pytest.mark.asyncio
async def test_repository_status_distinguishes_unknown_partial_and_complete(tmp_path) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("unknown-job", "local")
    repository.register_owner("partial-job", "local")
    repository.register_owner("complete-job", "local")
    partial = _report()
    partial.job_id = "partial-job"
    partial.completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[CompletenessIssue(code="partial", stage="parse", message="partial")],
    )
    complete = _report()
    complete.job_id = "complete-job"
    await FindingStore(tmp_path / "partial-job").store_report(partial)
    await FindingStore(tmp_path / "complete-job").store_report(complete)
    service = MCPService(repository)

    listed = await service.list_jobs(limit=10)
    by_raw_order = dict(
        zip(
            repository.list_job_ids("local"),
            listed["jobs"],
            strict=True,
        )
    )
    assert by_raw_order["unknown-job"]["status"] == "unknown"
    assert by_raw_order["unknown-job"]["status_source"] == "repository"
    assert by_raw_order["partial-job"]["status"] == "partial"
    assert by_raw_order["partial-job"]["completeness_status"] == "partial"
    assert by_raw_order["complete-job"]["status"] == "completed"
    assert by_raw_order["complete-job"]["completeness_status"] == "complete"
    for raw_job_id in ("unknown-job", "partial-job", "complete-job"):
        assert set(by_raw_order[raw_job_id]) == {
            "schema_version",
            "job_id",
            "status",
            "status_source",
            "completeness_status",
            "report_id",
            "completed_at",
        }


@pytest.mark.asyncio
@pytest.mark.parametrize("count", [10_000, 100_000])
async def test_job_list_limit_one_keeps_row_memory_bounded(count: int, monkeypatch) -> None:
    class Repository:
        public_signing_key = b"k" * 32

        def __init__(self) -> None:
            self.ids = [f"job-{index}" for index in range(count)]

        def list_job_ids(self, _principal_id: str) -> list[str]:
            return self.ids

    repository = Repository()
    service = MCPService(repository)

    async def status(raw_job_id: str) -> dict[str, object]:
        return {
            "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
            "job_id": raw_job_id,
            "status": "unknown",
        }

    monkeypatch.setattr(service, "_job_status", status)
    tracemalloc.start()
    try:
        page = await service.list_jobs(limit=1)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert len(page["jobs"]) == 1
    assert page["next_cursor"]
    assert peak < 2_000_000


@pytest.mark.asyncio
async def test_stdio_entrypoint_has_clean_framing_and_read_only_cache(tmp_path) -> None:
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    await FindingStore(tmp_path / "job-1").store_report(_report())
    _ = repository.public_signing_key
    before = _tree_hash(tmp_path)
    env = os.environ.copy()
    source_root = str(Path(__file__).resolve().parents[2] / "src")
    env["PYTHONPATH"] = source_root + os.pathsep + env.get("PYTHONPATH", "")
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "bundleInspector.mcp_server.server",
            "--cache-dir",
            str(tmp_path),
        ],
        env=env,
        cwd=str(Path(__file__).resolve().parents[2]),
    )
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as errlog:
        async with stdio_client(params, errlog=errlog) as streams:
            async with ClientSession(*streams) as client:
                await client.initialize()
                tools = await client.list_tools()
                assert {tool.name for tool in tools.tools} == {
                    "list_jobs", "get_report_page", "get_job_status",
                }
                result = await client.call_tool("list_jobs", {"limit": 10})
                assert not result.isError
                listed_payload = _decode_tool_result(result)
                assert (
                    listed_payload["schema_version"]
                    == PUBLIC_PROJECTION_SCHEMA_VERSION
                )
                _assert_public_revision(listed_payload["revision"])
                public_job_id = listed_payload["jobs"][0]["job_id"]
                assert (
                    listed_payload["jobs"][0]["schema_version"]
                    == PUBLIC_PROJECTION_SCHEMA_VERSION
                )
                status_result = await client.call_tool(
                    "get_job_status",
                    {"job_id": public_job_id},
                )
                status_payload = _decode_tool_result(status_result)
                assert (
                    status_payload["schema_version"]
                    == PUBLIC_PROJECTION_SCHEMA_VERSION
                )
                report_result = await client.call_tool(
                    "get_report_page",
                    {"job_id": public_job_id, "limit": 1},
                )
                report_payload = _decode_tool_result(report_result)
                assert (
                    report_payload["schema_version"]
                    == PUBLIC_PROJECTION_SCHEMA_VERSION
                )
                _assert_public_revision(report_payload["revision"])
                templates = await client.list_resource_templates()
                assert len(templates.resourceTemplates) == 1
                template = templates.resourceTemplates[0]
                assert template.uriTemplate == "bundleinspector://jobs/{job_id}"
                assert template.mimeType == "application/json"
                resource = await client.read_resource(
                    f"bundleinspector://jobs/{public_job_id}"
                )
                assert len(resource.contents) == 1
                resource_content = resource.contents[0]
                assert hasattr(resource_content, "text")
                assert resource_content.mimeType == "application/json"
                resource_payload = json.loads(resource_content.text)
                assert resource_payload == status_payload
                assert resource_payload["job_id"] == public_job_id
                encoded_resource = json.dumps(resource_payload, sort_keys=True)
                assert "job-1" not in _leak_surface(resource_payload)
                assert "sk_live_" not in encoded_resource
                with pytest.raises(McpError) as raw_error:
                    await client.read_resource("bundleinspector://jobs/job-1")
                assert "job-1" not in str(raw_error.value)
        errlog.seek(0)
        stderr_output = errlog.read()
    assert _tree_hash(tmp_path) == before
    assert "sk_live_" not in stderr_output


def test_http_transport_is_fail_closed_at_entrypoint(tmp_path) -> None:
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "bundleInspector.mcp_server.server",
            "--cache-dir",
            str(tmp_path),
            "--transport",
            "streamable-http",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert result.returncode != 0
    assert result.stdout == ""
    assert "invalid choice" in result.stderr


def test_repository_and_mcp_entrypoint_reject_a_linked_cache_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    cache_link = tmp_path / "cache-link"
    _make_directory_alias(cache_link, outside)

    with pytest.raises(UnsafePathError, match="symbolic link or junction"):
        JobRepository(cache_link)

    server_started = False

    def unexpected_server_start(service):
        nonlocal server_started
        server_started = True
        raise AssertionError("MCP server must not start with an unsafe cache directory")

    monkeypatch.setattr(server_module, "create_server", unexpected_server_start)
    monkeypatch.setattr(sys, "argv", ["bundleinspector-mcp", "--cache-dir", str(cache_link)])
    with pytest.raises(UnsafePathError, match="symbolic link or junction"):
        server_module.main()
    assert not server_started
    assert list(outside.iterdir()) == []


def test_repository_rejects_cache_directory_reparse_metadata(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    original_lstat = atomic_module.os.lstat

    def mark_cache_as_reparse(path: Path) -> os.stat_result | SimpleNamespace:
        metadata = original_lstat(path)
        if Path(path) == cache_dir:
            return SimpleNamespace(
                st_mode=metadata.st_mode,
                st_file_attributes=0x400,
            )
        return metadata

    monkeypatch.setattr(atomic_module.os, "lstat", mark_cache_as_reparse)

    with pytest.raises(UnsafePathError, match="symbolic link or junction"):
        JobRepository(cache_dir)


@pytest.mark.asyncio
async def test_job_queue_cancellation_waits_for_handler_cleanup() -> None:
    queue = JobQueue(max_concurrent=1)
    job = await queue.add("scan")
    started = asyncio.Event()
    cleaned = asyncio.Event()

    async def handler(_job):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cleaned.set()

    processing = asyncio.create_task(queue.process(handler))
    await started.wait()
    assert await queue.cancel(job.id)
    await processing
    assert cleaned.is_set()
    assert job.status == JobStatus.CANCELLED


def test_repository_ownership_is_create_once_and_fail_closed(tmp_path) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "alice")
    repository.register_owner("job-1", "alice")
    with pytest.raises(JobAccessError):
        repository.register_owner("job-1", "bob")

    (tmp_path / "legacy").mkdir()
    (tmp_path / "empty-owner").mkdir()
    (tmp_path / "empty-owner" / ".owner").write_text("", encoding="utf-8")
    (tmp_path / "corrupt-owner").mkdir()
    (tmp_path / "corrupt-owner" / ".owner").write_text("bad owner!", encoding="utf-8")
    with pytest.raises(JobAccessError):
        repository.assert_access("legacy", "local")
    with pytest.raises(JobAccessError):
        repository.assert_access("empty-owner", "local")
    with pytest.raises(JobAccessError):
        repository.assert_access("corrupt-owner", "local")


@pytest.mark.parametrize("job_id", ["Uppercase", "con", "job."])
def test_repository_rejects_nonportable_filesystem_job_ids(tmp_path, job_id: str) -> None:
    repository = JobRepository(tmp_path)
    with pytest.raises(ValueError, match="portable"):
        repository.register_owner(job_id, "Alice")
    assert not (tmp_path / job_id).exists()


@pytest.mark.asyncio
async def test_repository_keeps_principals_compatible_but_rejects_device_report_ids(tmp_path) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "Alice")
    assert repository.assert_access("job-1", "Alice") == tmp_path / "job-1"
    (tmp_path / "job-1" / "reports").mkdir()

    with pytest.raises(ValueError, match="portable"):
        await repository.get_report("job-1", "Alice", "con")


def test_repository_never_adopts_preexisting_ownerless_storage(tmp_path) -> None:
    repository = JobRepository(tmp_path)
    empty = tmp_path / "empty-job"
    empty.mkdir()
    legacy = tmp_path / "legacy-job"
    (legacy / "artifacts").mkdir(parents=True)

    with pytest.raises(JobAccessError, match="ownerless"):
        repository.register_owner("empty-job", "local")
    with pytest.raises(JobAccessError, match="ownerless"):
        repository.register_owner("legacy-job", "local")

    job_path, owned = repository.prepare_job(
        "legacy-job",
        "local",
        create=True,
        allow_legacy=True,
    )
    assert job_path == legacy
    assert owned is False
    assert not (empty / ".owner").exists()
    assert not (legacy / ".owner").exists()


def test_repository_rejects_malformed_legacy_markers(tmp_path) -> None:
    repository = JobRepository(tmp_path)
    job_path = tmp_path / "legacy-job"
    job_path.mkdir()
    (job_path / "checkpoint.json").mkdir()

    with pytest.raises(JobAccessError, match="unsafe"):
        repository.prepare_job("legacy-job", "local", create=False, allow_legacy=True)


def test_repository_rejects_linked_legacy_descendants(tmp_path) -> None:
    repository = JobRepository(tmp_path / "cache")
    job_path = repository.base_path / "legacy-job"
    artifacts = job_path / "artifacts"
    artifacts.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    _make_directory_alias(artifacts / "js", outside)

    with pytest.raises(JobAccessError, match="unsafe"):
        repository.prepare_job("legacy-job", "local", create=False, allow_legacy=True)


@pytest.mark.asyncio
async def test_repository_owner_registration_is_atomic_under_concurrency(tmp_path) -> None:
    repositories = [JobRepository(tmp_path) for _ in range(16)]
    await asyncio.gather(
        *[
            asyncio.to_thread(repository.register_owner, "same-job", "alice")
            for repository in repositories
        ]
    )
    assert (tmp_path / "same-job" / ".owner").read_bytes() == b"alice"

    principals = ["alice", "bob"] * 8

    def attempt(repository: JobRepository, principal: str) -> bool:
        try:
            repository.register_owner("contested-job", principal)
        except JobAccessError:
            return False
        return True

    results = await asyncio.gather(
        *[
            asyncio.to_thread(attempt, repository, principal)
            for repository, principal in zip(repositories, principals, strict=True)
        ]
    )
    winner = (tmp_path / "contested-job" / ".owner").read_text(encoding="utf-8")
    assert winner in {"alice", "bob"}
    assert results == [principal == winner for principal in principals]


def test_repository_owner_publish_failure_leaves_no_empty_final_file(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import bundleInspector.storage.atomic as atomic_module

    owner_path = tmp_path / "job-1" / ".owner"
    original_replace = atomic_module._replace_path

    def fail_owner_replace(source, destination) -> None:
        if Path(destination) == owner_path:
            raise OSError("injected owner publish failure")
        original_replace(source, Path(destination))

    monkeypatch.setattr(atomic_module, "_replace_path", fail_owner_replace)
    with pytest.raises(OSError, match="injected owner publish failure"):
        JobRepository(tmp_path).register_owner("job-1", "alice")

    assert not owner_path.exists()
    assert not list(owner_path.parent.glob(".owner.*.tmp"))

    (owner_path.parent / "artifacts").mkdir()
    with pytest.raises(JobAccessError):
        JobRepository(tmp_path).prepare_job(
            "job-1",
            "bob",
            create=True,
            allow_legacy=True,
        )

    monkeypatch.setattr(atomic_module, "_replace_path", original_replace)
    JobRepository(tmp_path).register_owner("job-1", "alice")
    assert owner_path.read_text(encoding="utf-8") == "alice"


@pytest.mark.asyncio
async def test_repository_read_only_sidecars_preserve_locked_report_and_key_reads(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import bundleInspector.storage.atomic as atomic_module

    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report()
    await FindingStore(tmp_path / "job-1").store_report(report)
    signing_key = repository.public_signing_key
    report_path = tmp_path / "job-1" / "reports" / "report-1.json"
    transaction_path = report_path.parent / REPORT_TRANSACTION_NAME
    transaction_lock = atomic_module._lock_path(transaction_path)
    report_head_key = tmp_path / "job-1" / REPORT_HEAD_KEY_NAME
    key_path = tmp_path / ".public-view-key"
    key_lock = atomic_module._lock_path(key_path)
    guarded_locks = {transaction_lock, key_lock}
    original_open = atomic_module._open_lock_handle

    def reject_writable(path: Path, *, writable: bool, create: bool):
        if path in guarded_locks and writable:
            raise PermissionError(errno.EACCES, "read-only sidecar", str(path))
        return original_open(path, writable=writable, create=create)

    monkeypatch.setattr(atomic_module, "_open_lock_handle", reject_writable)
    protected_files = (
        report_path,
        transaction_lock,
        report_head_key,
        key_path,
        key_lock,
    )
    protected_dirs = (report_path.parent, tmp_path)
    try:
        for path in protected_files:
            path.chmod(0o444)
        for path in protected_dirs:
            path.chmod(0o555)

        restored = await repository.get_report("job-1", "local", "report-1")
        assert restored is not None and restored.id == "report-1"
        assert JobRepository(tmp_path).public_signing_key == signing_key
    finally:
        for path in reversed(protected_dirs):
            path.chmod(0o755)
        for path in protected_files:
            path.chmod(0o600)

    transaction_lock.unlink()
    with pytest.raises(FileNotFoundError):
        await repository.get_report("job-1", "local", "report-1")


@pytest.mark.asyncio
@pytest.mark.parametrize("mismatch", ["report_id", "job_id"])
async def test_repository_rejects_report_payload_identity_mismatch(
    tmp_path,
    mismatch: str,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    reports = tmp_path / "job-1" / "reports"
    reports.mkdir()
    report = _report()
    report.id = "stored-report"
    report.job_id = "job-1"
    if mismatch == "report_id":
        report.id = "payload-report"
    else:
        report.job_id = "other-job"
    (reports / "stored-report.json").write_text(
        report.model_dump_json(),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="identity"):
        await repository.get_report("job-1", "local", "stored-report")

    repository.register_owner("valid-job", "local")
    valid = _report()
    valid.id = "valid-report"
    valid.job_id = "valid-job"
    await FindingStore(tmp_path / "valid-job").store_report(valid)
    service = MCPService(repository)
    listed = await service.list_jobs(limit=10)
    assert [row["job_id"] for row in listed["jobs"]] == [
        service._public_id("job", "valid-job")
    ]
    public_job_id = service._public_id("job", "job-1")
    assert public_job_id != "job-1"
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page(public_job_id)


@pytest.mark.asyncio
async def test_repository_does_not_list_or_read_hardlinked_reports(tmp_path) -> None:
    repository = JobRepository(tmp_path / "cache")
    repository.register_owner("job-1", "local")
    reports = repository.base_path / "job-1" / "reports"
    reports.mkdir()
    outside_report = tmp_path / "outside-report.json"
    report = _report()
    outside_report.write_text(report.model_dump_json(), encoding="utf-8")
    hardlinked_report = reports / "report-1.json"
    try:
        os.link(outside_report, hardlinked_report)
    except OSError as exc:
        raise AssertionError("hard-link creation failed") from exc

    with pytest.raises(UnsafePathError):
        await repository.list_report_ids("job-1", "local")
    with pytest.raises(UnsafePathError):
        await repository.get_report("job-1", "local", "report-1")


@pytest.mark.asyncio
async def test_repository_and_service_reject_nonfinite_report_numbers(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("bad-job", "local")
    reports = tmp_path / "bad-job" / "reports"
    reports.mkdir()
    payload = _report().model_dump(mode="json")
    payload["id"] = "bad-report"
    payload["job_id"] = "bad-job"
    payload["duration_seconds"] = float("inf")
    (reports / "bad-report.json").write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(ValidationError, match="finite number"):
        await repository.get_report("bad-job", "local", "bad-report")

    repository.register_owner("valid-job", "local")
    valid = _report()
    valid.id = "valid-report"
    valid.job_id = "valid-job"
    await FindingStore(tmp_path / "valid-job").store_report(valid)
    service = MCPService(repository)
    listed = await service.list_jobs(limit=10)
    assert [row["job_id"] for row in listed["jobs"]] == [
        service._public_id("job", "valid-job")
    ]

    mutated = valid.model_copy(deep=True)
    mutated.findings[0].risk_score = float("nan")

    snapshot = await repository.get_report_snapshot("valid-job", "local")
    assert snapshot is not None

    async def mutated_snapshot(*_args, **_kwargs):
        return mutated, snapshot[1]

    monkeypatch.setattr(repository, "get_report_snapshot", mutated_snapshot)
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page(service._public_id("job", "valid-job"), limit=1)


@pytest.mark.asyncio
async def test_repository_rejects_linked_job_owner_and_report_paths(tmp_path) -> None:
    outside = tmp_path.parent / f"{tmp_path.name}-outside"
    outside.mkdir()
    (outside / ".owner").write_text("local", encoding="utf-8")
    linked_job = tmp_path / "linked-job"
    _make_directory_alias(linked_job, outside)

    repository = JobRepository(tmp_path)
    with pytest.raises(ValueError, match="links|escapes"):
        repository.assert_access("linked-job", "local")

    linked_owner_job = tmp_path / "linked-owner"
    linked_owner_job.mkdir()
    owner_alias = _make_file_alias(linked_owner_job / ".owner", outside / ".owner")
    if owner_alias == "symlink":
        with pytest.raises(ValueError, match="links|escapes"):
            repository.assert_access("linked-owner", "local")
    else:
        with pytest.raises(JobAccessError, match="ownership is unavailable"):
            repository.assert_access("linked-owner", "local")

    repository.register_owner("job-1", "local")
    reports = tmp_path / "job-1" / "reports"
    reports.mkdir()
    outside_report = outside / "report.json"
    outside_report.write_text(_report().model_dump_json(), encoding="utf-8")
    _make_file_alias(reports / "linked-report.json", outside_report)
    with pytest.raises(
        UnsafePathError,
        match="not a regular file|link count is not one",
    ):
        await repository.list_report_ids("job-1", "local")


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("page_kind", "limit", "message"),
    [
        ("invalid", 1, "page_kind"),
        ("findings", True, "limit"),
        ("findings", False, "limit"),
        ("findings", 0, "limit"),
        ("findings", 101, "limit"),
        ("findings", 1.5, "limit"),
        ("findings", "1", "limit"),
    ],
)
async def test_public_report_service_rejects_invalid_page_request_before_io(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
    page_kind: object,
    limit: object,
    message: str,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    await FindingStore(tmp_path / "job-1").store_report(_report(count=100))
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    calls = {"jobs": 0, "generation": 0, "snapshot": 0, "prepare": 0}
    original_jobs = repository.list_job_ids
    original_generation = repository.get_report_generation
    original_snapshot = repository.get_report_snapshot
    original_prepare = service.projector.prepare_report

    def counted_jobs(*args, **kwargs):
        calls["jobs"] += 1
        return original_jobs(*args, **kwargs)

    async def counted_generation(*args, **kwargs):
        calls["generation"] += 1
        return await original_generation(*args, **kwargs)

    async def counted_snapshot(*args, **kwargs):
        calls["snapshot"] += 1
        return await original_snapshot(*args, **kwargs)

    def counted_prepare(*args, **kwargs):
        calls["prepare"] += 1
        return original_prepare(*args, **kwargs)

    monkeypatch.setattr(repository, "list_job_ids", counted_jobs)
    monkeypatch.setattr(repository, "get_report_generation", counted_generation)
    monkeypatch.setattr(repository, "get_report_snapshot", counted_snapshot)
    monkeypatch.setattr(service.projector, "prepare_report", counted_prepare)

    with pytest.raises(ValueError, match=message):
        await service.get_report_page(
            public_job_id,
            page_kind=page_kind,
            limit=limit,
        )

    assert calls == {"jobs": 0, "generation": 0, "snapshot": 0, "prepare": 0}


@pytest.mark.asyncio
async def test_public_report_service_prepares_once_per_authenticated_generation(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report(count=205)
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    calls = {"prepare": 0, "snapshot": 0}
    original_prepare = service.projector.prepare_report
    original_snapshot = repository.get_report_snapshot

    def counted_prepare(*args, **kwargs):
        calls["prepare"] += 1
        return original_prepare(*args, **kwargs)

    async def counted_snapshot(*args, **kwargs):
        calls["snapshot"] += 1
        return await original_snapshot(*args, **kwargs)

    monkeypatch.setattr(service.projector, "prepare_report", counted_prepare)
    monkeypatch.setattr(repository, "get_report_snapshot", counted_snapshot)

    first = await service.get_report_page(public_job_id, limit=50)
    cursor = first["next_cursor"]
    returned = first["page_count"]
    while cursor is not None:
        page = await service.get_report_page(public_job_id, limit=50, cursor=str(cursor))
        returned += page["page_count"]
        cursor = page["next_cursor"]

    assert returned == len(report.findings)
    assert calls == {"prepare": 1, "snapshot": 1}

    changed = _report(count=205)
    changed.findings[0].title = "Semantically changed endpoint"
    await FindingStore(tmp_path / "job-1").store_report(changed)
    with pytest.raises(CursorError, match="revision"):
        await service.get_report_page(
            public_job_id,
            limit=50,
            cursor=str(first["next_cursor"]),
        )
    assert calls == {"prepare": 2, "snapshot": 2}


@pytest.mark.asyncio
async def test_public_report_service_rebuilds_once_for_restart_continuation(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    await FindingStore(tmp_path / "job-1").store_report(_report(count=125))
    first_service = MCPService(repository)
    public_job_id = first_service._public_id("job", "job-1")
    first = await first_service.get_report_page(public_job_id, limit=25)
    assert first["next_cursor"] is not None

    restarted = MCPService(JobRepository(tmp_path))
    calls = 0
    original_prepare = restarted.projector.prepare_report

    def counted_prepare(*args, **kwargs):
        nonlocal calls
        calls += 1
        return original_prepare(*args, **kwargs)

    monkeypatch.setattr(restarted.projector, "prepare_report", counted_prepare)
    continued = await restarted.get_report_page(
        public_job_id,
        limit=25,
        cursor=str(first["next_cursor"]),
    )

    assert continued["page_offset"] == 25
    assert calls == 1


@pytest.mark.asyncio
async def test_public_report_service_serializes_concurrent_cold_preparation(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    await FindingStore(tmp_path / "job-1").store_report(_report(count=125))
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    calls = 0
    original_prepare = service.projector.prepare_report

    def counted_prepare(*args, **kwargs):
        nonlocal calls
        calls += 1
        return original_prepare(*args, **kwargs)

    monkeypatch.setattr(service.projector, "prepare_report", counted_prepare)
    pages = await asyncio.gather(
        *(service.get_report_page(public_job_id, limit=25) for _ in range(8))
    )

    assert {page["revision"] for page in pages} == {pages[0]["revision"]}
    assert calls == 1


@pytest.mark.asyncio
async def test_public_report_service_rejects_oversized_prepared_snapshot_atomically(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    await FindingStore(tmp_path / "job-1").store_report(_report())
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    original_prepare = service.projector.prepare_report
    calls = 0

    def oversized_prepare(*args, **kwargs):
        nonlocal calls
        calls += 1
        prepared = original_prepare(*args, **kwargs)
        return replace(prepared, estimated_bytes=MAX_SNAPSHOT_CACHE_BYTES + 1)

    monkeypatch.setattr(service.projector, "prepare_report", oversized_prepare)
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page(public_job_id, limit=1)
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page(public_job_id, limit=1)
    assert calls == 2


@pytest.mark.asyncio
async def test_public_report_service_enforces_item_preflight_atomically(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report(count=2)
    await FindingStore(tmp_path / "job-1").store_report(report)
    total_items = (
        len(report.findings)
        + len(report.assets)
        + len(report.correlations)
        + len(report.clusters)
    )
    service = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=total_items - 1,
            max_bytes=MAX_SNAPSHOT_CACHE_BYTES,
        ),
    )

    def forbidden_secret_work(*_args, **_kwargs):
        raise AssertionError("secret work must not run after report item preflight failure")

    monkeypatch.setattr(
        service.projector,
        "_bounded_secret_replacements",
        forbidden_secret_work,
    )
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page(service._public_id("job", "job-1"), limit=1)

    assert service._snapshot_cache.entry_count == 0
    assert service._report_cache_index == {}


@pytest.mark.asyncio
async def test_public_report_service_byte_budget_accepts_exact_and_rejects_one_less(
    tmp_path,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = Report(id="empty-report", job_id="job-1")
    report.compute_summary()
    await FindingStore(tmp_path / "job-1").store_report(report)
    calibration = MCPService(repository)
    prepared = calibration.projector.prepare_report(report)
    public_job_id = calibration._public_id("job", "job-1")

    exact = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=1,
            max_bytes=prepared.estimated_bytes,
        ),
    )
    exact_page = await exact.get_report_page(public_job_id, limit=1)
    assert exact_page["page_total"] == 0
    assert exact._snapshot_cache.estimated_bytes == prepared.estimated_bytes

    one_byte_short = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=1,
            max_bytes=prepared.estimated_bytes - 1,
        ),
    )
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await one_byte_short.get_report_page(public_job_id, limit=1)
    assert one_byte_short._snapshot_cache.entry_count == 0
    assert one_byte_short._report_cache_index == {}


def test_public_service_secret_work_caps_are_independent_and_injectable(tmp_path) -> None:
    repository = JobRepository(tmp_path)
    default = MCPService(repository)
    assert default._public_projection_limits.max_secret_patterns == 4_096
    assert default._public_projection_limits.max_secret_pattern_bytes == 16 * 1024
    assert default._public_projection_limits.max_bytes == 64 * 1024 * 1024

    constrained = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=7,
            max_bytes=99,
        ),
    )
    assert constrained._public_projection_limits.max_secret_patterns == 7
    assert constrained._public_projection_limits.max_secret_pattern_bytes == 99


@pytest.mark.asyncio
async def test_public_job_list_rejects_oversized_prepared_snapshot_atomically(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    await FindingStore(tmp_path / "job-1").store_report(_report())
    service = MCPService(repository)
    original_prepare = service._prepare_public_job_snapshot
    calls = 0

    async def oversized_prepare(probe):
        nonlocal calls
        calls += 1
        prepared = await original_prepare(probe)
        return replace(prepared, estimated_items=MAX_SNAPSHOT_CACHE_ITEMS + 1)

    monkeypatch.setattr(service, "_prepare_public_job_snapshot", oversized_prepare)
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.list_jobs(limit=1)
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.list_jobs(limit=1)
    assert calls == 2
    assert service._snapshot_cache.entry_count == 0
    assert service._snapshot_cache.estimated_items == 0
    assert service._snapshot_cache.estimated_bytes == 0


@pytest.mark.asyncio
async def test_public_job_snapshot_item_preflight_avoids_marker_and_status_work(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    service = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=2,
            max_bytes=4_096,
        ),
    )
    monkeypatch.setattr(
        repository,
        "list_job_ids",
        lambda _principal: ["budget-job-0", "budget-job-1", "budget-job-2"],
    )
    calls = {"generation": 0, "status": 0}

    async def generation(*_args, **_kwargs):
        calls["generation"] += 1
        return ReportStorageGeneration(token="g" * 64, size_bytes=1)

    async def status(_raw_job_id: str):
        calls["status"] += 1
        raise AssertionError("status work must not run after item preflight failure")

    monkeypatch.setattr(repository, "get_report_generation", generation)
    monkeypatch.setattr(service, "_job_status", status)
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.list_jobs(limit=1)

    assert calls == {"generation": 0, "status": 0}
    assert service._snapshot_cache.entry_count == 0


@pytest.mark.asyncio
async def test_public_job_snapshot_byte_budget_stops_at_crossing_row_and_is_exact(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    raw_job_ids = [f"byte-budget-job-{index}" for index in range(3)]
    monkeypatch.setattr(repository, "list_job_ids", lambda _principal: raw_job_ids)

    async def generation(raw_job_id: str, _principal_id: str, _report_id=None):
        return ReportStorageGeneration(
            token=hashlib.sha256(raw_job_id.encode("utf-8")).hexdigest(),
            size_bytes=1,
        )

    monkeypatch.setattr(repository, "get_report_generation", generation)

    def install_status(service: MCPService, calls: list[str]) -> None:
        async def status(raw_job_id: str):
            calls.append(raw_job_id)
            return {
                "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
                "job_id": service._public_id("job", raw_job_id),
                "status": "completed",
                "status_source": "report",
                "completeness_status": "complete",
                "report_id": service._public_id("report", f"report-{raw_job_id}"),
                "completed_at": None,
            }

        monkeypatch.setattr(service, "_job_status", status)

    calibration = MCPService(repository)
    calibration_calls: list[str] = []
    install_status(calibration, calibration_calls)
    probe = await calibration._probe_public_jobs()
    prepared = await calibration._prepare_public_job_snapshot(probe)
    row_weights = [
        len(sealed) + len(marker) + len(row)
        for sealed, marker, row in zip(
            prepared._sealed_job_ids,
            prepared._marker_commitments,
            prepared._rows,
            strict=True,
        )
    ]
    context_weight = prepared.estimated_bytes - sum(row_weights)

    crossing_calls: list[str] = []
    crossing = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=3,
            max_bytes=context_weight + row_weights[0],
        ),
    )
    install_status(crossing, crossing_calls)
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await crossing.list_jobs(limit=1)
    assert crossing_calls == raw_job_ids[:2]
    assert crossing._snapshot_cache.entry_count == 0

    exact_calls: list[str] = []
    exact = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=3,
            max_bytes=prepared.estimated_bytes,
        ),
    )
    install_status(exact, exact_calls)
    assert (await exact.list_jobs(limit=1))["page_total"] == 3
    assert exact_calls == raw_job_ids
    assert exact._snapshot_cache.estimated_bytes == prepared.estimated_bytes

    one_byte_short_calls: list[str] = []
    one_byte_short = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=3,
            max_bytes=prepared.estimated_bytes - 1,
        ),
    )
    install_status(one_byte_short, one_byte_short_calls)
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await one_byte_short.list_jobs(limit=1)
    assert one_byte_short_calls == raw_job_ids
    assert one_byte_short._snapshot_cache.entry_count == 0


@pytest.mark.asyncio
async def test_public_job_list_builds_status_rows_once_and_binds_latest_generations(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    for index in range(3):
        job_id = f"job-{index}"
        repository.register_owner(job_id, "local")
        report = _report(count=1)
        report.id = f"report-{index}"
        report.job_id = job_id
        await FindingStore(tmp_path / job_id).store_report(report)
    service = MCPService(repository)
    original_status = service._job_status
    status_calls = 0

    async def counted_status(raw_job_id: str):
        nonlocal status_calls
        status_calls += 1
        return await original_status(raw_job_id)

    monkeypatch.setattr(service, "_job_status", counted_status)
    first = await service.list_jobs(limit=1)
    cursor = first["next_cursor"]
    rows = list(first["jobs"])
    while cursor is not None:
        page = await service.list_jobs(limit=1, cursor=str(cursor))
        rows.extend(page["jobs"])
        cursor = page["next_cursor"]

    assert len(rows) == 3
    assert status_calls == 3

    restarted = MCPService(JobRepository(tmp_path))
    restarted_status = restarted._job_status
    restarted_calls = 0

    async def counted_restarted_status(raw_job_id: str):
        nonlocal restarted_calls
        restarted_calls += 1
        return await restarted_status(raw_job_id)

    monkeypatch.setattr(restarted, "_job_status", counted_restarted_status)
    continued = await restarted.list_jobs(limit=1, cursor=str(first["next_cursor"]))
    assert continued["page_offset"] == 1
    assert restarted_calls == 3

    before_change = await service.list_jobs(limit=3)
    assert before_change["revision"] == first["revision"]
    changed = _report(count=1)
    changed.id = "report-0"
    changed.job_id = "job-0"
    changed.findings[0].title = "Generation-only status mutation"
    await FindingStore(tmp_path / "job-0").store_report(changed)
    after_change = await service.list_jobs(limit=3)
    assert {
        row["job_id"]: row for row in after_change["jobs"]
    } == {
        row["job_id"]: row for row in before_change["jobs"]
    }
    assert [row["job_id"] for row in after_change["jobs"]] == [
        service._public_id("job", raw_job_id)
        for raw_job_id in repository.list_job_ids("local")
    ]
    assert after_change["revision"] != before_change["revision"]
    with pytest.raises(ValueError, match="revision"):
        await service.list_jobs(limit=1, cursor=str(first["next_cursor"]))
    assert status_calls == 6


@pytest.mark.asyncio
async def test_public_report_service_drains_ten_thousand_findings_with_one_prepare(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("large-job", "local")
    report = _report(count=10_000)
    report.id = "large-report"
    report.job_id = "large-job"
    await FindingStore(tmp_path / "large-job").store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "large-job")
    calls = {"prepare": 0, "snapshot": 0}
    original_prepare = service.projector.prepare_report
    original_snapshot = repository.get_report_snapshot

    def counted_prepare(*args, **kwargs):
        calls["prepare"] += 1
        return original_prepare(*args, **kwargs)

    async def counted_snapshot(*args, **kwargs):
        calls["snapshot"] += 1
        return await original_snapshot(*args, **kwargs)

    monkeypatch.setattr(service.projector, "prepare_report", counted_prepare)
    monkeypatch.setattr(repository, "get_report_snapshot", counted_snapshot)
    returned = 0
    cursor: str | None = None
    while True:
        page = await service.get_report_page(
            public_job_id,
            limit=100,
            cursor=cursor,
        )
        returned += page["page_count"]
        cursor = page["next_cursor"]
        if cursor is None:
            break

    assert returned == len(report.findings)
    assert calls == {"prepare": 1, "snapshot": 1}
    retained = repr(service._snapshot_cache._entries)
    index = repr(service._report_cache_index)
    assert "large-job" not in retained + index
    assert "large-report" not in retained + index
    assert "sk_live_" not in retained + index


@pytest.mark.asyncio
async def test_public_report_service_evicts_oldest_exact_report_after_32_entries(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    store = FindingStore(tmp_path / "job-1")
    report_ids: list[str] = []
    for index in range(33):
        report = _report(count=2)
        report.id = f"report-{index}"
        report.job_id = "job-1"
        await store.store_report(report)
        report_ids.append(report.id)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    prepare_calls = 0
    original_prepare = service.projector.prepare_report

    def counted_prepare(*args, **kwargs):
        nonlocal prepare_calls
        prepare_calls += 1
        return original_prepare(*args, **kwargs)

    monkeypatch.setattr(service.projector, "prepare_report", counted_prepare)
    for report_id in report_ids:
        await service.get_report_page(
            public_job_id,
            report_id=service._public_id("report", report_id),
            limit=1,
        )

    assert service._snapshot_cache.entry_count == 32
    assert len(service._report_cache_index) == 32
    await service.get_report_page(
        public_job_id,
        report_id=service._public_id("report", report_ids[0]),
        limit=1,
    )
    assert prepare_calls == 34


@pytest.mark.asyncio
async def test_public_report_service_keeps_headless_legacy_report_uncached(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("legacy-job", "local")
    reports_path = tmp_path / "legacy-job" / "reports"
    reports_path.mkdir()
    report = _report(count=10)
    report.id = "legacy-report"
    report.job_id = "legacy-job"
    (reports_path / "legacy-report.json").write_text(
        report.model_dump_json(),
        encoding="utf-8",
    )
    service = MCPService(repository)
    public_job_id = service._public_id("job", "legacy-job")
    prepare_calls = 0
    original_prepare = service.projector.prepare_report

    def counted_prepare(*args, **kwargs):
        nonlocal prepare_calls
        prepare_calls += 1
        return original_prepare(*args, **kwargs)

    monkeypatch.setattr(service.projector, "prepare_report", counted_prepare)
    first = await service.get_report_page(public_job_id, limit=5)
    await service.get_report_page(
        public_job_id,
        limit=5,
        cursor=str(first["next_cursor"]),
    )

    assert prepare_calls == 2
    assert service._snapshot_cache.entry_count == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("error_type", [OSError, ValueError])
async def test_public_legacy_job_list_propagates_second_queue_read_failure(
    tmp_path,
    error_type: type[OSError] | type[ValueError],
) -> None:
    private_path = "C:/LEGACY_QUEUE_SECOND_READ_PRIVATE_CANARY/state"

    class FailSecondReadQueue:
        def __init__(self) -> None:
            self.calls = 0

        def get_job(self, _job_id: str) -> Job | None:
            self.calls += 1
            if self.calls == 2:
                raise error_type(private_path)
            return None

    repository = JobRepository(tmp_path)
    repository.register_owner("legacy-queue-job", "local")
    reports_path = tmp_path / "legacy-queue-job" / "reports"
    reports_path.mkdir()
    report = _report(count=1)
    report.id = "legacy-queue-report"
    report.job_id = "legacy-queue-job"
    (reports_path / "legacy-queue-report.json").write_text(
        report.model_dump_json(),
        encoding="utf-8",
    )
    assert await repository.get_report_generation("legacy-queue-job", "local") is None
    queue = FailSecondReadQueue()
    service = MCPService(repository, queue=queue)

    with pytest.raises(PublicResourceUnavailable, match="^resource unavailable$") as error:
        await service.list_jobs(limit=1)

    assert error.value.__cause__ is None
    assert error.value.__suppress_context__ is True
    assert "LEGACY_QUEUE_SECOND_READ_PRIVATE_CANARY" not in str(error.value)
    assert private_path not in str(error.value)
    assert queue.calls == 2
    assert service._snapshot_cache.entry_count == 0
    assert service._snapshot_cache.estimated_items == 0
    assert service._snapshot_cache.estimated_bytes == 0
    assert service._jobs_cache_key is None

    recovered = await service.list_jobs(limit=1)

    assert recovered["page_total"] == 1
    assert recovered["page_count"] == 1
    assert recovered["jobs"][0]["status"] == "completed"
    assert queue.calls == 4
    assert service._snapshot_cache.entry_count == 0
    assert service._jobs_cache_key is None


@pytest.mark.asyncio
async def test_public_legacy_job_list_rechecks_item_budget_before_status_work(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    raw_job_ids = [f"legacy-budget-job-{index}" for index in range(3)]
    for index, raw_job_id in enumerate(raw_job_ids):
        repository.register_owner(raw_job_id, "local")
        reports_path = tmp_path / raw_job_id / "reports"
        reports_path.mkdir()
        report = _report(count=1)
        report.id = f"legacy-budget-report-{index}"
        report.job_id = raw_job_id
        (reports_path / f"{report.id}.json").write_text(
            report.model_dump_json(),
            encoding="utf-8",
        )
        assert await repository.get_report_generation(raw_job_id, "local") is None

    original_list = repository.list_job_ids
    enumerations = 0

    def growing_authorized_list(principal_id: str) -> list[str]:
        nonlocal enumerations
        enumerations += 1
        job_ids = original_list(principal_id)
        return job_ids[:2] if enumerations == 1 else job_ids

    service = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=2,
            max_bytes=MAX_SNAPSHOT_CACHE_BYTES,
        ),
    )
    status_calls = 0
    original_status = service._job_status

    async def counted_status(raw_job_id: str) -> dict[str, object]:
        nonlocal status_calls
        status_calls += 1
        return await original_status(raw_job_id)

    monkeypatch.setattr(repository, "list_job_ids", growing_authorized_list)
    monkeypatch.setattr(service, "_job_status", counted_status)

    with pytest.raises(PublicResourceUnavailable, match="^resource unavailable$"):
        await service.list_jobs(limit=1)

    assert enumerations == 2
    assert status_calls == 0
    assert service._snapshot_cache.entry_count == 0
    assert service._snapshot_cache.estimated_items == 0
    assert service._snapshot_cache.estimated_bytes == 0
    assert service._jobs_cache_key is None


@pytest.mark.asyncio
async def test_public_legacy_job_list_enforces_exact_incremental_byte_budget(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    raw_job_ids = [f"legacy-byte-job-{index}" for index in range(3)]
    for index, raw_job_id in enumerate(raw_job_ids):
        repository.register_owner(raw_job_id, "local")
        reports_path = tmp_path / raw_job_id / "reports"
        reports_path.mkdir()
        report = _report(count=1)
        report.id = f"legacy-byte-report-{index}"
        report.job_id = raw_job_id
        (reports_path / f"{report.id}.json").write_text(
            report.model_dump_json(),
            encoding="utf-8",
        )
        assert await repository.get_report_generation(raw_job_id, "local") is None

    calibration = MCPService(repository)
    ordered_job_ids = repository.list_job_ids("local")
    encoded_rows = [
        calibration._encode_public_row(await calibration._job_status(raw_job_id))
        for raw_job_id in ordered_job_ids
    ]
    principal_binding = calibration._public_id("principal", "local")
    context_weight = len(calibration._canonical_bytes({
        "principal": principal_binding,
        "revision": "0" * 64,
    }))
    raw_job_id_weights = [
        len(raw_job_id.encode("utf-8"))
        for raw_job_id in ordered_job_ids
    ]
    row_weights = [
        raw_job_id_weight + len(encoded_row)
        for raw_job_id_weight, encoded_row in zip(
            raw_job_id_weights,
            encoded_rows,
            strict=True,
        )
    ]

    def install_status_counter(service: MCPService, calls: list[str]) -> None:
        original_status = service._job_status

        async def counted_status(raw_job_id: str) -> dict[str, object]:
            calls.append(raw_job_id)
            return await original_status(raw_job_id)

        monkeypatch.setattr(service, "_job_status", counted_status)

    exact_calls: list[str] = []
    exact = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=len(ordered_job_ids),
            max_bytes=context_weight + sum(row_weights),
        ),
    )
    install_status_counter(exact, exact_calls)
    exact_page = await exact.list_jobs(limit=1)

    assert exact_page["page_total"] == len(ordered_job_ids)
    assert exact_calls == ordered_job_ids
    assert exact._snapshot_cache.entry_count == 0
    assert exact._jobs_cache_key is None

    raw_crossing_calls: list[str] = []
    raw_crossing = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=len(ordered_job_ids),
            max_bytes=context_weight + row_weights[0],
        ),
    )
    install_status_counter(raw_crossing, raw_crossing_calls)

    with pytest.raises(PublicResourceUnavailable, match="^resource unavailable$"):
        await raw_crossing.list_jobs(limit=1)

    assert raw_crossing_calls == ordered_job_ids[:1]
    assert raw_crossing._snapshot_cache.entry_count == 0
    assert raw_crossing._snapshot_cache.estimated_items == 0
    assert raw_crossing._snapshot_cache.estimated_bytes == 0
    assert raw_crossing._jobs_cache_key is None

    row_crossing_calls: list[str] = []
    row_crossing = MCPService(
        repository,
        snapshot_cache_limits=SnapshotCacheLimits(
            max_entries=1,
            max_items=len(ordered_job_ids),
            max_bytes=(
                context_weight
                + row_weights[0]
                + raw_job_id_weights[1]
            ),
        ),
    )
    install_status_counter(row_crossing, row_crossing_calls)

    with pytest.raises(PublicResourceUnavailable, match="^resource unavailable$"):
        await row_crossing.list_jobs(limit=1)

    assert row_crossing_calls == ordered_job_ids[:2]
    assert row_crossing._snapshot_cache.entry_count == 0
    assert row_crossing._snapshot_cache.estimated_items == 0
    assert row_crossing._snapshot_cache.estimated_bytes == 0
    assert row_crossing._jobs_cache_key is None


@pytest.mark.asyncio
async def test_public_report_service_rejects_orphaned_authenticated_head_key(
    tmp_path,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    report = _report(count=10)
    await FindingStore(tmp_path / "job-1").store_report(report)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    await service.get_report_page(public_job_id, limit=5)

    (tmp_path / "job-1" / REPORT_HEAD_KEY_NAME).unlink()
    modified = report.model_copy(deep=True)
    modified.findings[0].title = "Unverified orphan-key mutation"
    atomic_module.atomic_write_text(
        tmp_path / "job-1" / "reports" / "report-1.json",
        modified.model_dump_json(),
    )

    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_report_page(public_job_id, limit=5)
    restarted = MCPService(JobRepository(tmp_path))
    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await restarted.get_report_page(public_job_id, limit=5)


@pytest.mark.asyncio
async def test_public_report_service_rechecks_generation_after_projection(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    repository.register_owner("job-1", "local")
    original = _report(count=20)
    await FindingStore(tmp_path / "job-1").store_report(original)
    service = MCPService(repository)
    public_job_id = service._public_id("job", "job-1")
    original_generation = repository.get_report_generation
    generation_calls = 0
    prepare_calls = 0
    original_prepare = service.projector.prepare_report

    def counted_prepare(*args, **kwargs):
        nonlocal prepare_calls
        prepare_calls += 1
        return original_prepare(*args, **kwargs)

    async def mutate_before_first_release(*args, **kwargs):
        nonlocal generation_calls
        generation_calls += 1
        if generation_calls == 3:
            changed = _report(count=20)
            changed.findings[0].title = "Committed during projection"
            await FindingStore(tmp_path / "job-1").store_report(changed)
        return await original_generation(*args, **kwargs)

    monkeypatch.setattr(service.projector, "prepare_report", counted_prepare)
    monkeypatch.setattr(repository, "get_report_generation", mutate_before_first_release)
    page = await service.get_report_page(public_job_id, limit=5)

    assert page["findings"][0]["title"] == "Committed during projection"
    assert prepare_calls == 2


@pytest.mark.asyncio
async def test_public_job_snapshot_materializes_ten_thousand_statuses_once(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    service = MCPService(repository)
    raw_job_ids = [f"bulk-job-{index}" for index in range(10_000)]
    generation_calls = 0
    status_calls = 0

    monkeypatch.setattr(repository, "list_job_ids", lambda _principal: raw_job_ids)

    async def generation(raw_job_id: str, _principal_id: str, _report_id=None):
        nonlocal generation_calls
        generation_calls += 1
        return ReportStorageGeneration(
            token=hashlib.sha256(raw_job_id.encode("utf-8")).hexdigest(),
            size_bytes=512,
        )

    async def status(raw_job_id: str):
        nonlocal status_calls
        status_calls += 1
        return {
            "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
            "job_id": service._public_id("job", raw_job_id),
            "status": "completed",
            "status_source": "report",
            "completeness_status": "complete",
            "report_id": service._public_id("report", f"report-{raw_job_id}"),
            "completed_at": None,
        }

    monkeypatch.setattr(repository, "get_report_generation", generation)
    monkeypatch.setattr(service, "_job_status", status)
    first = await service.list_jobs(limit=100)
    assert first["next_cursor"] is not None
    second = await service.list_jobs(limit=100, cursor=str(first["next_cursor"]))

    assert first["page_count"] == second["page_count"] == 100
    assert second["page_offset"] == 100
    assert status_calls == 10_000
    assert generation_calls == 20_100
    assert service._snapshot_cache.entry_count == 1
    assert service._snapshot_cache.estimated_items == 10_000
    assert service._snapshot_cache.estimated_bytes < MAX_SNAPSHOT_CACHE_BYTES


@pytest.mark.asyncio
async def test_public_job_continuation_revalidates_only_returned_rows(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    service = MCPService(repository)
    raw_job_ids = [f"paged-job-{index}" for index in range(1_000)]
    generations = {
        raw_job_id: hashlib.sha256(raw_job_id.encode("utf-8")).hexdigest()
        for raw_job_id in raw_job_ids
    }
    generations["paged-job-900"] = "GENERATION_PRIVATE_CANARY_900"
    generation_calls = 0
    status_calls = 0
    monkeypatch.setattr(repository, "list_job_ids", lambda _principal: raw_job_ids)

    async def generation(raw_job_id: str, _principal_id: str, _report_id=None):
        nonlocal generation_calls
        generation_calls += 1
        return ReportStorageGeneration(
            token=generations[raw_job_id],
            size_bytes=512,
        )

    async def status(raw_job_id: str):
        nonlocal status_calls
        status_calls += 1
        return {
            "schema_version": PUBLIC_PROJECTION_SCHEMA_VERSION,
            "job_id": service._public_id("job", raw_job_id),
            "status": "completed",
            "status_source": "report",
            "completeness_status": "complete",
            "report_id": service._public_id("report", f"report-{raw_job_id}"),
            "completed_at": None,
        }

    monkeypatch.setattr(repository, "get_report_generation", generation)
    monkeypatch.setattr(service, "_job_status", status)
    first = await service.list_jobs(limit=100)
    assert generation_calls == 2_000
    assert status_calls == 1_000
    cache_key = service._jobs_cache_key
    assert cache_key is not None
    cached = service._snapshot_cache.get(cache_key)
    assert cached is not None
    assert not hasattr(cached, "_raw_job_ids")
    assert not hasattr(cached, "_markers")
    retained_bytes = b"".join(
        cached._sealed_job_ids + cached._marker_commitments + cached._rows
    )
    assert b"paged-job-900" not in retained_bytes
    assert b"GENERATION_PRIVATE_CANARY_900" not in retained_bytes

    generations["paged-job-900"] = "a" * 64
    second = await service.list_jobs(limit=100, cursor=str(first["next_cursor"]))
    assert second["page_offset"] == 100
    assert second["revision"] == first["revision"]
    assert generation_calls == 2_100
    assert status_calls == 1_000

    generations["paged-job-150"] = "b" * 64
    with pytest.raises(ValueError, match="revision"):
        await service.list_jobs(limit=100, cursor=str(first["next_cursor"]))
    assert generation_calls == 2_200

    refreshed = await service.list_jobs(limit=100)
    assert refreshed["revision"] != first["revision"]
    assert generation_calls == 4_200
    assert status_calls == 2_000
    with pytest.raises(ValueError, match="revision"):
        await service.list_jobs(limit=100, cursor=str(first["next_cursor"]))
    assert generation_calls == 4_200


@pytest.mark.asyncio
async def test_public_queue_job_continuation_rechecks_owner_without_cache_leak(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    queue = JobQueue(max_concurrent=1)
    first_job = await queue.add("QUEUE_INPUT_CANARY_FIRST")
    second_job = await queue.add("QUEUE_INPUT_CANARY_SECOND")
    for job in (first_job, second_job):
        repository.register_owner(job.id, "local")
    monkeypatch.setattr(
        repository,
        "list_job_ids",
        lambda _principal: [first_job.id, second_job.id],
    )
    service = MCPService(repository, queue=queue)

    first = await service.list_jobs(limit=1)
    cache_key = service._jobs_cache_key
    assert cache_key is not None
    cached = service._snapshot_cache.get(cache_key)
    assert cached is not None
    retained_bytes = b"".join(
        cached._sealed_job_ids + cached._marker_commitments + cached._rows
    )
    assert first_job.id.encode("utf-8") not in retained_bytes
    assert second_job.id.encode("utf-8") not in retained_bytes
    assert b"QUEUE_INPUT_CANARY" not in retained_bytes

    (tmp_path / second_job.id / ".owner").write_text("other", encoding="utf-8")
    with pytest.raises(ValueError, match="revision"):
        await service.list_jobs(limit=1, cursor=str(first["next_cursor"]))
    assert service._snapshot_cache.entry_count == 0


@pytest.mark.asyncio
async def test_public_queue_first_page_rechecks_owner_after_each_enumeration(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    queue = JobQueue(max_concurrent=1)
    job = await queue.add("QUEUE_REVOKED_DURING_PROBE_CANARY")
    repository.register_owner(job.id, "local")
    original_list = repository.list_job_ids
    enumerations = 0

    def revoke_after_second_enumeration(principal_id: str) -> list[str]:
        nonlocal enumerations
        visible = original_list(principal_id)
        enumerations += 1
        if enumerations == 2:
            (tmp_path / job.id / ".owner").write_text("other", encoding="utf-8")
        return visible

    monkeypatch.setattr(repository, "list_job_ids", revoke_after_second_enumeration)
    page = await MCPService(repository, queue=queue).list_jobs(limit=1)

    assert enumerations >= 3
    assert page["page_total"] == 0
    assert page["jobs"] == []
    assert "QUEUE_REVOKED_DURING_PROBE_CANARY" not in json.dumps(page)


@pytest.mark.asyncio
async def test_public_queue_direct_status_rechecks_owner(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository = JobRepository(tmp_path)
    queue = JobQueue(max_concurrent=1)
    job = await queue.add("QUEUE_REVOKED_STATUS_CANARY")
    repository.register_owner(job.id, "local")
    service = MCPService(repository, queue=queue)
    public_job_id = service._public_id("job", job.id)
    original_list = repository.list_job_ids

    def revoke_after_enumeration(principal_id: str) -> list[str]:
        visible = original_list(principal_id)
        (tmp_path / job.id / ".owner").write_text("other", encoding="utf-8")
        return visible

    monkeypatch.setattr(repository, "list_job_ids", revoke_after_enumeration)

    with pytest.raises(PublicResourceUnavailable, match="resource unavailable"):
        await service.get_job_status(public_job_id)


@pytest.mark.asyncio
async def test_public_job_continuation_rejects_tampered_sealed_binding(tmp_path) -> None:
    repository = JobRepository(tmp_path)
    for index in range(2):
        raw_job_id = f"sealed-job-{index}"
        repository.register_owner(raw_job_id, "local")
        report = _report(count=1)
        report.id = f"sealed-report-{index}"
        report.job_id = raw_job_id
        await FindingStore(tmp_path / raw_job_id).store_report(report)
    service = MCPService(repository)
    first = await service.list_jobs(limit=1)
    cache_key = service._jobs_cache_key
    assert cache_key is not None
    cached = service._snapshot_cache.get(cache_key)
    assert cached is not None
    sealed = list(cached._sealed_job_ids)
    sealed[1] = sealed[1][:-1] + bytes([sealed[1][-1] ^ 1])
    tampered = replace(cached, _sealed_job_ids=tuple(sealed))
    service._snapshot_cache.put(
        cache_key,
        tampered,
        estimated_items=tampered.estimated_items,
        estimated_bytes=tampered.estimated_bytes,
    )

    with pytest.raises(ValueError, match="revision"):
        await service.list_jobs(limit=1, cursor=str(first["next_cursor"]))
    assert service._snapshot_cache.entry_count == 0
