"""Canonical-byte pagination locks for the bounded privileged passive views.

These tests intentionally use the producer's largest reachable row shapes.  A caller's item
limit remains the signed cursor budget, while the producer must return the largest ordered prefix
whose complete typed DTO fits the canonical-data target.  The wire independently rejects forged
underfill below the shared floor or above the producer target.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any

import pytest

from bundleInspector.mcp_server.contract.analysis import (
    AnalysisCompletenessView,
    AnalysisKind,
    AnalysisRef,
    CappedPassName,
    EvidenceRef,
    FindingQuery,
    FindingQueryPage,
    FindingSummary,
)
from bundleInspector.mcp_server.contract.canonical import canonical_json_bytes
from bundleInspector.mcp_server.contract.envelopes import CapabilityTier
from bundleInspector.mcp_server.contract.flow import FlowEndpoint, FlowPathView, FlowStep
from bundleInspector.mcp_server.contract.neighborhood import CorrelationNeighborhoodView
from bundleInspector.mcp_server.contract.provenance import ProvenanceKind, ProvenanceView
from bundleInspector.mcp_server.contract.request_contract import RequestContractView
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.wire import (
    ServiceOutputError,
    WireRequestContext,
    success_result,
)
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    AssetSource,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    Correlation,
    EdgeType,
    Evidence,
    Finding,
    JSAsset,
    LoadMethod,
    Report,
    RiskTier,
    Severity,
)

_KEY = b"output-budget-pagination-key-32b"
_PAGE_TARGET_BYTES = 96 * 1024
_UNDERFILL_FLOOR_BYTES = 64 * 1024
_DATA_HARD_LIMIT_BYTES = 128 * 1024
_HOST_HARD_LIMIT_BYTES = 256 * 1024
_MAX_SAFE_INTEGER = (1 << 53) - 1


def _data_bytes(value: Any) -> int:
    payload = value.model_dump(mode="json") if hasattr(value, "model_dump") else value
    return len(canonical_json_bytes(payload))


def _host_visible_bytes(result: Any) -> int:
    return len(
        canonical_json_bytes(
            result.model_dump(mode="json", by_alias=True, exclude_none=True)
        )
    )


def _assert_served(
    tool_name: str,
    value: Any,
    *,
    analysis_id: str,
    context: WireRequestContext,
) -> None:
    result = success_result(
        tool_name,
        value,
        capability_tier=CapabilityTier.PASSIVE,
        analysis_id=analysis_id,
        request_context=context,
    )
    assert result.isError is False
    assert _data_bytes(value) <= _PAGE_TARGET_BYTES
    assert _host_visible_bytes(result) <= _HOST_HARD_LIMIT_BYTES


def _assert_byte_limited_prefix(value: Any, *, requested_capacity: int) -> None:
    assert 0 < value.returned < requested_capacity
    assert value.truncated is True
    assert value.next_cursor is not None
    assert _UNDERFILL_FLOOR_BYTES <= _data_bytes(value) <= _PAGE_TARGET_BYTES


def _wire_ref() -> AnalysisRef:
    return AnalysisRef(
        analysis_id="priv-analysis-output-budget",
        analysis_revision="analysis-revision-output-budget",
        projection_revision="projection-revision-output-budget",
        analysis_kind=AnalysisKind.LOCAL,
    )


def _wire_evidence(*, finding_id: str | None = None) -> EvidenceRef:
    ref = _wire_ref()
    return EvidenceRef(
        analysis_id=ref.analysis_id,
        analysis_revision=ref.analysis_revision,
        projection_revision=ref.projection_revision,
        scoped_evidence_digest="a" * 64,
        finding_id=finding_id,
    )


def _wire_summary(index: int, *, title: str) -> FindingSummary:
    finding_id = f"priv-finding-output-{index:03d}"
    return FindingSummary(
        finding_id=finding_id,
        evidence_ref=_wire_evidence(finding_id=finding_id),
        category="endpoint",
        severity="high",
        confidence="high",
        title=title,
        meaning={
            "kind": "unclassified", "basis": "unknown", "execution": "unverified",
            "security_impact": "not_assessed", "limitations": ["semantic_classification_unavailable"],
        },
        tags_total=0,
        tags_truncated=False,
        risk_tier="P1",
        risk_score_permille=900,
        raw_severity="high",
        raw_risk_tier="P1",
        raw_risk_score_permille=900,
        is_noise=False,
        confirmed=False,
        likely_false_positive=False,
    )


def _wire_finding_page_at_size(target_bytes: int) -> FindingQueryPage:
    titles = ["", ""]

    def build() -> FindingQueryPage:
        return FindingQueryPage(
            analysis_ref=_wire_ref(),
            findings=tuple(
                _wire_summary(index, title=title)
                for index, title in enumerate(titles)
            ),
            total=3,
            returned=2,
            truncated=True,
            next_cursor="cursor-next",
        )

    base_bytes = _data_bytes(build())
    padding = target_bytes - base_bytes
    if padding < 0 or padding > 2 * 65_536:
        raise AssertionError("wire page target cannot be represented by two bounded titles")
    titles[0] = "A" * min(padding, 65_536)
    titles[1] = "B" * max(0, padding - 65_536)
    page = build()
    assert _data_bytes(page) == target_bytes
    return page


def _wire_finding_context(*, limit: int) -> WireRequestContext:
    return WireRequestContext(
        limit=limit,
        cursor_present=False,
        finding_query=FindingQuery(),
    )


@pytest.mark.parametrize(
    ("payload_bytes", "accepted"),
    (
        (_UNDERFILL_FLOOR_BYTES - 1, False),
        (_UNDERFILL_FLOOR_BYTES, True),
        (_PAGE_TARGET_BYTES, True),
        (_PAGE_TARGET_BYTES + 1, False),
    ),
)
def test_wire_accepts_underfilled_finding_page_only_inside_exact_byte_band(
    payload_bytes: int,
    accepted: bool,
) -> None:
    page = _wire_finding_page_at_size(payload_bytes)

    def operation() -> Any:
        return success_result(
            "query_findings",
            page,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=page.analysis_ref.analysis_id,
            request_context=_wire_finding_context(limit=100),
        )

    if accepted:
        result = operation()
        assert result.isError is False
        assert _host_visible_bytes(result) <= _HOST_HARD_LIMIT_BYTES
    else:
        with pytest.raises(ServiceOutputError):
            operation()


def test_wire_still_accepts_a_small_page_that_fills_the_requested_capacity() -> None:
    page = FindingQueryPage(
        analysis_ref=_wire_ref(),
        findings=(_wire_summary(0, title="a"), _wire_summary(1, title="b")),
        total=3,
        returned=2,
        truncated=True,
        next_cursor="cursor-next",
    )
    assert _data_bytes(page) < _UNDERFILL_FLOOR_BYTES
    result = success_result(
        "query_findings",
        page,
        capability_tier=CapabilityTier.PASSIVE,
        analysis_id=page.analysis_ref.analysis_id,
        request_context=_wire_finding_context(limit=2),
    )
    assert result.isError is False


def _large_underfilled_flow() -> FlowPathView:
    ref = _wire_ref()
    finding_ref = "priv-finding-output-flow"
    evidence_ref = _wire_evidence(finding_id=finding_ref)
    description = ""

    def build() -> FlowPathView:
        return FlowPathView(
            analysis_ref=ref,
            evidence_ref=evidence_ref,
            finding_ref=finding_ref,
            state="confirmed",
            direction="forward",
            source=FlowEndpoint(
                kind="location",
                line=1,
                evidence_ref=evidence_ref,
            ),
            sink=FlowEndpoint(
                kind="fetch",
                line=2,
                evidence_ref=evidence_ref,
            ),
            steps=(
                FlowStep(order=0, description=description, evidence_ref=evidence_ref),
            ),
            step_count=1,
            total=2,
            returned=1,
            truncated=True,
            next_cursor="cursor-next",
        )

    target = _UNDERFILL_FLOOR_BYTES + 1024
    padding = target - _data_bytes(build())
    assert 0 < padding <= 65_536
    description = "F" * padding
    view = build()
    assert _data_bytes(view) == target
    return view


def test_wire_does_not_extend_byte_underfill_to_non_allowlisted_flow_pages() -> None:
    view = _large_underfilled_flow()
    with pytest.raises(ServiceOutputError):
        success_result(
            "get_flow_path",
            view,
            capability_tier=CapabilityTier.PASSIVE,
            analysis_id=view.analysis_ref.analysis_id,
            request_context=WireRequestContext(
                finding_id=view.finding_ref,
                direction="forward",
                max_steps=8,
                cursor_present=False,
            ),
        )


@lru_cache(maxsize=1)
def _maximum_finding_fixture() -> tuple[
    PrivilegedAnalysisProjector,
    Any,
    tuple[str, ...],
]:
    raw_key = "output-budget-findings"
    url = "https://example.com/max-findings.js"
    findings = [
        Finding(
            id=f"finding-{index:03d}",
            rule_id="R" * 100,
            category=Category.ENDPOINT,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            title="T" * 300,
            evidence=Evidence(file_url=url, file_hash="f" * 64, line=index + 1),
            extracted_value=f"/api/{index}",
            value_type="V" * 100,
            tags=[f"{tag:02d}" + ("x" * 98) for tag in range(50)],
            risk_tier=RiskTier.P0,
            risk_score=99_999.0,
        )
        for index in range(100)
    ]
    report = Report(
        id="maximum-finding-report",
        job_id=raw_key,
        assets=(JSAsset(id="finding-asset", url=url),),
        findings=findings,
    )
    report.compute_summary()
    projector = PrivilegedAnalysisProjector(_KEY)
    prepared = projector.prepare_finding_query(
        report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=raw_key,
        principal_id="output-budget-principal",
        query=FindingQuery(),
    )
    expected = tuple(
        projector._finding_summary_from_prepared(encoded).finding_id
        for encoded in prepared._findings
    )
    return projector, prepared, expected


def _finding_candidate_with_next(
    projector: PrivilegedAnalysisProjector,
    page: FindingQueryPage,
    next_item: FindingSummary,
) -> FindingQueryPage:
    assert page.next_cursor is not None
    state = projector._decode_cursor(page.next_cursor)
    state["offset"] = int(state["offset"]) + 1
    cursor = projector._encode_cursor(state)
    return FindingQueryPage(
        analysis_ref=page.analysis_ref,
        findings=(*page.findings, next_item),
        total=page.total,
        returned=page.returned + 1,
        truncated=True,
        next_cursor=cursor,
    )


def test_maximum_finding_page_is_maximal_replayable_and_losslessly_drainable() -> None:
    projector, prepared, expected = _maximum_finding_fixture()

    def call(cursor: str | None) -> FindingQueryPage:
        return projector.query_prepared_findings(prepared, limit=100, cursor=cursor)

    first = call(None)
    _assert_served(
        "query_findings",
        first,
        analysis_id=first.analysis_ref.analysis_id,
        context=_wire_finding_context(limit=100),
    )
    _assert_byte_limited_prefix(first, requested_capacity=100)
    assert first.next_cursor is not None
    first_state = projector._decode_cursor(first.next_cursor)
    assert first_state["limit"] == 100
    assert first_state["offset"] == first.returned

    second = call(first.next_cursor)
    assert second.findings
    assert call(first.next_cursor).model_dump(mode="json") == second.model_dump(mode="json")
    candidate = _finding_candidate_with_next(projector, first, second.findings[0])
    assert _data_bytes(candidate) > _PAGE_TARGET_BYTES

    found: list[str] = []
    cursor: str | None = None
    while True:
        page = call(cursor)
        assert 0 < page.returned <= 100
        assert _data_bytes(page) <= _PAGE_TARGET_BYTES
        found.extend(item.finding_id for item in page.findings)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert tuple(found) == expected
    assert len(found) == len(set(found)) == first.total == 100


@lru_cache(maxsize=1)
def _maximum_completeness_fixture() -> tuple[
    PrivilegedAnalysisProjector,
    Report,
    tuple[int, ...],
]:
    details = {
        "event_count": _MAX_SAFE_INTEGER,
        "failure_count": _MAX_SAFE_INTEGER,
        "discovered": _MAX_SAFE_INTEGER,
        "retained": _MAX_SAFE_INTEGER,
        "dropped": _MAX_SAFE_INTEGER,
        "request_limit": _MAX_SAFE_INTEGER,
        "websocket_limit": _MAX_SAFE_INTEGER,
        "resumable_frontier": True,
        "truncated": True,
        "status_codes": list(range(4096)),
        "truncated_candidates": _MAX_SAFE_INTEGER,
        "truncated_candidates_lower_bound": _MAX_SAFE_INTEGER,
        "truncated_candidates_unknown": _MAX_SAFE_INTEGER,
        "capped_passes": {
            pass_name.value: _MAX_SAFE_INTEGER for pass_name in CappedPassName
        },
    }
    expected = tuple(range(1, 101))
    issues = [
        CompletenessIssue(
            code="correlation_graph_truncated",
            stage="correlate",
            message="bounded output issue",
            affected_count=affected_count,
            details=details,
        )
        for affected_count in expected
    ]
    report = Report(
        id="maximum-completeness-report",
        job_id="output-budget-completeness",
        completeness=AnalysisCompleteness(
            status=CompletenessStatus.PARTIAL,
            issues=issues,
        ),
    )
    report.compute_summary()
    return PrivilegedAnalysisProjector(_KEY), report, expected


def _completeness_candidate_with_next(
    projector: PrivilegedAnalysisProjector,
    page: AnalysisCompletenessView,
    next_issue: Any,
) -> AnalysisCompletenessView:
    assert page.next_cursor is not None
    state = projector._decode_cursor(page.next_cursor)
    state["offset"] = int(state["offset"]) + 1
    cursor = projector._encode_cursor(state)
    issues = (*page.issues, next_issue)
    payload = {
        "analysis_ref": page.analysis_ref,
        "status": page.status,
        "stage_completeness": page.stage_completeness,
        "issues": issues,
        "total": page.total,
        "returned": page.returned + 1,
        "issues_truncated": True,
        "truncated": True,
        "next_cursor": cursor,
    }
    return AnalysisCompletenessView.model_validate(
        {
            **payload,
            "evidence_ref": projector._evidence_ref_from_analysis_ref(
                page.analysis_ref,
                component="analysis_completeness",
                claim=payload,
            ),
        }
    )


def test_maximum_completeness_page_is_maximal_replayable_and_losslessly_drainable() -> None:
    projector, report, expected = _maximum_completeness_fixture()

    def call(cursor: str | None) -> AnalysisCompletenessView:
        return projector.completeness(
            report,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=report.job_id,
            principal_id="output-budget-principal",
            limit=100,
            cursor=cursor,
        )

    first = call(None)
    _assert_served(
        "get_completeness",
        first,
        analysis_id=first.analysis_ref.analysis_id,
        context=WireRequestContext(limit=100, cursor_present=False),
    )
    _assert_byte_limited_prefix(first, requested_capacity=100)
    assert first.next_cursor is not None
    state = projector._decode_cursor(first.next_cursor)
    assert state["limit"] == 100
    assert state["offset"] == first.returned

    second = call(first.next_cursor)
    assert second.issues
    assert call(first.next_cursor).model_dump(mode="json") == second.model_dump(mode="json")
    candidate = _completeness_candidate_with_next(projector, first, second.issues[0])
    assert _data_bytes(candidate) > _PAGE_TARGET_BYTES

    found: list[int] = []
    cursor: str | None = None
    while True:
        page = call(cursor)
        assert 0 < page.returned <= 100
        assert _data_bytes(page) <= _PAGE_TARGET_BYTES
        found.extend(issue.affected_count for issue in page.issues)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert tuple(found) == expected
    assert len(found) == len(set(found)) == first.total == 100


@lru_cache(maxsize=1)
def _maximum_provenance_fixture() -> tuple[
    PrivilegedAnalysisProjector,
    Report,
    tuple[JSAsset, ...],
    tuple[str, ...],
    tuple[tuple[str, ProvenanceKind], ...],
]:
    raw_key = "output-budget-provenance"
    assets = tuple(
        JSAsset(
            id=f"asset-{index:03d}",
            url=f"https://example.com/{index:03d}.js",
            content_hash="f" * 64,
            source=AssetSource.HEADLESS,
            load_method=LoadMethod.NETWORK_CAPTURE,
            status_code=999,
            language_hint="typescript",
            normalized_hash="e" * 64,
            ast_hash="d" * 64,
            parse_success=True,
            parse_errors=["bounded"] * 100,
            has_sourcemap=True,
            sourcemap_hash="c" * 64,
        )
        for index in range(50)
    )
    report = Report(
        id="maximum-provenance-report",
        job_id=raw_key,
        assets=list(assets),
    )
    report.compute_summary()
    projector = PrivilegedAnalysisProjector(_KEY)
    subject_refs = tuple(projector.asset_id(asset.id, raw_key) for asset in assets[:20])
    kind_order = (
        ProvenanceKind.COLLECTOR,
        ProvenanceKind.PARSER,
        ProvenanceKind.SOURCEMAP,
        ProvenanceKind.LOAD_CONTEXT,
    )
    expected = tuple(
        (asset_ref, kind)
        for asset_ref in sorted(projector.asset_id(asset.id, raw_key) for asset in assets)
        for kind in kind_order
    )
    return projector, report, assets, subject_refs, expected


def _provenance_candidate_with_next(
    projector: PrivilegedAnalysisProjector,
    page: ProvenanceView,
    next_record: Any,
) -> ProvenanceView:
    assert page.next_cursor is not None
    state = projector._decode_cursor(page.next_cursor)
    state["offset"] = int(state["offset"]) + 1
    cursor = projector._encode_cursor(state)
    records = (*page.records, next_record)
    payload = {
        "analysis_ref": page.analysis_ref,
        "subject_refs": page.subject_refs,
        "records": records,
        "total": page.total,
        "returned": page.returned + 1,
        "truncated": True,
        "next_cursor": cursor,
    }
    return ProvenanceView.model_validate(
        {
            **payload,
            "evidence_ref": projector._evidence_ref_from_analysis_ref(
                page.analysis_ref,
                component="provenance",
                claim=payload,
            ),
        }
    )


def test_maximum_provenance_page_is_maximal_replayable_and_losslessly_drainable() -> None:
    projector, report, assets, subject_refs, expected = _maximum_provenance_fixture()

    def call(cursor: str | None) -> ProvenanceView:
        return projector.provenance(
            report,
            assets=assets,
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=report.job_id,
            principal_id="output-budget-principal",
            subject_refs=subject_refs,
            limit=200,
            cursor=cursor,
        )

    first = call(None)
    _assert_served(
        "get_provenance",
        first,
        analysis_id=first.analysis_ref.analysis_id,
        context=WireRequestContext(
            subject_refs=subject_refs,
            limit=200,
            cursor_present=False,
        ),
    )
    _assert_byte_limited_prefix(first, requested_capacity=200)
    assert first.next_cursor is not None
    state = projector._decode_cursor(first.next_cursor)
    assert state["limit"] == 200
    assert state["offset"] == first.returned

    second = call(first.next_cursor)
    assert second.records
    assert call(first.next_cursor).model_dump(mode="json") == second.model_dump(mode="json")
    candidate = _provenance_candidate_with_next(projector, first, second.records[0])
    assert _data_bytes(candidate) > _PAGE_TARGET_BYTES

    found: list[tuple[str, ProvenanceKind]] = []
    cursor: str | None = None
    while True:
        page = call(cursor)
        assert 0 < page.returned <= 200
        assert _data_bytes(page) <= _PAGE_TARGET_BYTES
        found.extend((record.asset_ref, record.kind) for record in page.records)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert tuple(found) == expected
    assert len(found) == len(set(found)) == first.total == 200


@lru_cache(maxsize=1)
def _maximum_request_fixture() -> tuple[
    PrivilegedAnalysisProjector,
    Report,
    Finding,
    frozenset[str],
    tuple[str, ...],
]:
    raw_key = "output-budget-request"

    def field_name(index: int) -> str:
        return f"h{index:03d}-" + ("n" * 195)

    names = tuple(field_name(index) for index in range(200))
    finding = Finding(
        id="maximum-request-finding",
        rule_id="request-contract",
        category=Category.ENDPOINT,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title="maximum request contract",
        evidence=Evidence(
            file_url="https://example.com/request.js",
            file_hash="f" * 64,
            line=1,
        ),
        extracted_value="/api/maximum",
        value_type="api_endpoint",
        metadata={
            "request_contract": {
                "method": "POST",
                "url": "https://api.example.com/maximum",
                "headers": dict.fromkeys(names, "v" * 200),
                "query_params": {},
                "body": {"kind": "json", "shape": {}},
                "confidence": "high",
                "notes": [],
            }
        },
    )
    report = Report(
        id="maximum-request-report",
        job_id=raw_key,
        findings=[finding],
    )
    report.compute_summary()
    return (
        PrivilegedAnalysisProjector(_KEY),
        report,
        finding,
        frozenset(names),
        tuple(sorted(names)),
    )


def _request_candidate_with_next(
    projector: PrivilegedAnalysisProjector,
    page: RequestContractView,
    next_field: Any,
) -> RequestContractView:
    assert page.next_cursor is not None
    state = projector._decode_cursor(page.next_cursor)
    state["offset"] = int(state["offset"]) + 1
    cursor = projector._encode_cursor(state)
    headers = (*page.headers, next_field)
    payload = {
        "analysis_ref": page.analysis_ref,
        "finding_ref": page.finding_ref,
        "field_selector": page.field_selector,
        "method": page.method,
        "url_template": page.url_template,
        "content_type": page.content_type,
        "confidence": page.confidence,
        "auth": page.auth,
        "headers": headers,
        "query_params": page.query_params,
        "body": page.body,
        "notes": page.notes,
        "notes_truncated": page.notes_truncated,
        "names_truncated": page.names_truncated,
        "total": page.total,
        "returned": page.returned + 1,
        "truncated": True,
        "next_cursor": cursor,
    }
    return RequestContractView.model_validate(
        {
            **payload,
            "evidence_ref": projector._evidence_ref_from_analysis_ref(
                page.analysis_ref,
                component="request_contract",
                claim=payload,
                finding_id=page.finding_ref,
                asset_ref=page.evidence_ref.asset_ref,
            ),
        }
    )


def test_maximum_request_page_is_maximal_replayable_and_losslessly_drainable() -> None:
    projector, report, finding, selector, expected = _maximum_request_fixture()

    def call(cursor: str | None) -> RequestContractView:
        view = projector.request_contract(
            report,
            finding,
            raw_analysis_key=report.job_id,
            analysis_kind=AnalysisKind.LOCAL,
            principal_id="output-budget-principal",
            field_selector=selector,
            limit=100,
            cursor=cursor,
        )
        assert view is not None
        return view

    first = call(None)
    _assert_served(
        "get_request_contract",
        first,
        analysis_id=first.analysis_ref.analysis_id,
        context=WireRequestContext(
            finding_id=first.finding_ref,
            field_selector=tuple(sorted(selector)),
            limit=100,
            cursor_present=False,
        ),
    )
    _assert_byte_limited_prefix(first, requested_capacity=100)
    assert first.next_cursor is not None
    state = projector._decode_cursor(first.next_cursor)
    assert state["limit"] == 100
    assert state["offset"] == first.returned

    second = call(first.next_cursor)
    assert second.headers
    assert call(first.next_cursor).model_dump(mode="json") == second.model_dump(mode="json")
    candidate = _request_candidate_with_next(projector, first, second.headers[0])
    assert _data_bytes(candidate) > _PAGE_TARGET_BYTES

    found: list[str] = []
    cursor: str | None = None
    while True:
        page = call(cursor)
        assert 0 < page.returned <= 100
        assert _data_bytes(page) <= _PAGE_TARGET_BYTES
        assert not page.query_params and not page.body.fields and not page.notes
        found.extend(field.name for field in page.headers)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert tuple(found) == expected
    assert len(found) == len(set(found)) == first.total == 200


@lru_cache(maxsize=1)
def _maximum_graph_fixture() -> tuple[
    PrivilegedAnalysisProjector,
    Report,
    str,
    tuple[str, ...],
    tuple[str, ...],
]:
    raw_key = "output-budget-graph"
    url = "https://example.com/graph.js"
    findings = [
        Finding(
            id=f"finding-{index:03d}",
            rule_id="graph",
            category=Category.ENDPOINT,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            title=f"graph finding {index}",
            evidence=Evidence(file_url=url, file_hash="f" * 64, line=index + 1),
            extracted_value=f"/api/{index}",
        )
        for index in range(200)
    ]
    correlations = [
        Correlation(
            id=f"correlation-{index:03d}",
            edge_type=EdgeType.SAME_FILE,
            source_finding_id="finding-000",
            target_finding_id=f"finding-{index + 1:03d}",
            confidence=Confidence.MEDIUM,
            reasoning="bounded",
        )
        for index in range(199)
    ]
    correlations.extend(
        Correlation(
            id=f"correlation-{199 + index:03d}",
            edge_type=EdgeType.SAME_FILE,
            source_finding_id=f"finding-{1 + (index % 198):03d}",
            target_finding_id=f"finding-{1 + ((index + 1) % 198):03d}",
            confidence=Confidence.MEDIUM,
            reasoning="bounded",
        )
        for index in range(201)
    )
    report = Report(
        id="maximum-graph-report",
        job_id=raw_key,
        assets=[JSAsset(id="graph-asset", url=url)],
        findings=findings,
        correlations=correlations,
    )
    report.compute_summary()
    projector = PrivilegedAnalysisProjector(_KEY)
    snapshot = projector._build_neighborhood_snapshot(
        report,
        seed_finding_ids=("finding-000",),
        allowed_edge_types=None,
        max_hops=2,
    )
    expected_nodes = tuple(
        projector.finding_id(finding.id, raw_key) for finding, _hop in snapshot.nodes
    )
    expected_edges = tuple(
        projector.correlation_id(correlation.id, raw_key)
        for correlation in snapshot.edges
    )
    seed_ref = projector.finding_id("finding-000", raw_key)
    return projector, report, seed_ref, expected_nodes, expected_edges


def _graph_candidate_with_next(
    projector: PrivilegedAnalysisProjector,
    page: CorrelationNeighborhoodView,
    next_page: CorrelationNeighborhoodView,
) -> CorrelationNeighborhoodView:
    assert page.next_cursor is not None
    state = projector._decode_cursor(page.next_cursor)
    nodes = page.nodes
    edges = page.edges
    if next_page.nodes:
        nodes = (*nodes, next_page.nodes[0])
        state["node_offset"] = int(state["node_offset"]) + 1
    else:
        assert next_page.edges
        edges = (*edges, next_page.edges[0])
        state["edge_offset"] = int(state["edge_offset"]) + 1
    cursor = projector._encode_cursor(state)
    payload = {
        "analysis_ref": page.analysis_ref,
        "seed_refs": page.seed_refs,
        "allowed_edge_types": page.allowed_edge_types,
        "max_hops": page.max_hops,
        "max_nodes": page.max_nodes,
        "max_edges": page.max_edges,
        "nodes": nodes,
        "edges": edges,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "total": page.total,
        "returned": len(nodes) + len(edges),
        "has_cycles": page.has_cycles,
        "truncated": True,
        "next_cursor": cursor,
    }
    return CorrelationNeighborhoodView.model_validate(
        {
            **payload,
            "evidence_ref": projector._evidence_ref_from_analysis_ref(
                page.analysis_ref,
                component="correlation_neighborhood",
                claim=payload,
            ),
        }
    )


def test_maximum_graph_page_is_maximal_replayable_and_losslessly_drainable() -> None:
    projector, report, seed_ref, expected_nodes, expected_edges = _maximum_graph_fixture()

    def call(cursor: str | None) -> CorrelationNeighborhoodView:
        return projector.correlation_neighborhood(
            report,
            seed_finding_ids=("finding-000",),
            analysis_kind=AnalysisKind.LOCAL,
            raw_analysis_key=report.job_id,
            principal_id="output-budget-principal",
            seed_refs=(seed_ref,),
            max_hops=2,
            max_nodes=200,
            max_edges=400,
            cursor=cursor,
        )

    first = call(None)
    _assert_served(
        "get_correlation_neighborhood",
        first,
        analysis_id=first.analysis_ref.analysis_id,
        context=WireRequestContext(
            seed_refs=(seed_ref,),
            allowed_edge_types=None,
            max_hops=2,
            max_nodes=200,
            max_edges=400,
            cursor_present=False,
        ),
    )
    _assert_byte_limited_prefix(first, requested_capacity=600)
    assert first.next_cursor is not None
    state = projector._decode_cursor(first.next_cursor)
    assert state["max_nodes"] == 200
    assert state["max_edges"] == 400
    assert state["node_offset"] == first.node_count
    assert state["edge_offset"] == first.edge_count

    second = call(first.next_cursor)
    assert second.nodes or second.edges
    assert call(first.next_cursor).model_dump(mode="json") == second.model_dump(mode="json")
    candidate = _graph_candidate_with_next(projector, first, second)
    assert _data_bytes(candidate) > _PAGE_TARGET_BYTES

    nodes: list[str] = []
    edges: list[str] = []
    cursor: str | None = None
    while True:
        page = call(cursor)
        assert 0 < page.returned <= 600
        assert _data_bytes(page) <= _PAGE_TARGET_BYTES
        nodes.extend(node.finding_ref for node in page.nodes)
        edges.extend(edge.edge_id for edge in page.edges)
        cursor = page.next_cursor
        if cursor is None:
            break
    assert tuple(nodes) == expected_nodes
    assert tuple(edges) == expected_edges
    assert len(nodes) == len(set(nodes)) == 200
    assert len(edges) == len(set(edges)) == 400
    assert len(nodes) + len(edges) == first.total == 600


def test_fixture_full_pages_reproduce_the_pre_fix_128_kib_failures() -> None:
    finding_projector, prepared, _expected_findings = _maximum_finding_fixture()
    finding_page = finding_projector.query_prepared_findings(prepared, limit=100)
    completeness_projector, completeness_report, _expected_issues = (
        _maximum_completeness_fixture()
    )
    completeness_page = completeness_projector.completeness(
        completeness_report,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=completeness_report.job_id,
        principal_id="output-budget-principal",
        limit=100,
    )
    provenance_projector, provenance_report, assets, subject_refs, _expected_records = (
        _maximum_provenance_fixture()
    )
    provenance_page = provenance_projector.provenance(
        provenance_report,
        assets=assets,
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=provenance_report.job_id,
        principal_id="output-budget-principal",
        subject_refs=subject_refs,
        limit=200,
    )
    request_projector, request_report, request_finding, selector, _expected_names = (
        _maximum_request_fixture()
    )
    request_page = request_projector.request_contract(
        request_report,
        request_finding,
        raw_analysis_key=request_report.job_id,
        analysis_kind=AnalysisKind.LOCAL,
        principal_id="output-budget-principal",
        field_selector=selector,
        limit=100,
    )
    graph_projector, graph_report, seed_ref, _expected_nodes, _expected_edges = (
        _maximum_graph_fixture()
    )
    graph_page = graph_projector.correlation_neighborhood(
        graph_report,
        seed_finding_ids=("finding-000",),
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=graph_report.job_id,
        principal_id="output-budget-principal",
        seed_refs=(seed_ref,),
        max_hops=2,
        max_nodes=200,
        max_edges=400,
    )
    assert request_page is not None
    sizes = {
        "query_findings": _data_bytes(finding_page),
        "get_completeness": _data_bytes(completeness_page),
        "get_provenance": _data_bytes(provenance_page),
        "get_request_contract": _data_bytes(request_page),
        "get_correlation_neighborhood": _data_bytes(graph_page),
    }
    assert all(size <= _PAGE_TARGET_BYTES for size in sizes.values()), sizes
    assert all(size <= _DATA_HARD_LIMIT_BYTES for size in sizes.values()), sizes
