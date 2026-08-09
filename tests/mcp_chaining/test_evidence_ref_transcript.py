"""VAL-044: executable local/remote EvidenceRef transcript over the real passive service."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel

from bundleInspector.mcp_server.contract.analysis import (
    AnalysisKind,
    AnalysisRef,
    EvidenceRef,
    FindingComponent,
)
from bundleInspector.mcp_server.contract.source import DisclosureCandidate
from bundleInspector.mcp_server.privileged.artifact_provider import JobArtifactGateway
from bundleInspector.mcp_server.privileged.disclosure import SourceDisclosureLedger
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.service import (
    PassiveAnalysisBinding,
    PassiveMCPService,
)
from bundleInspector.mcp_server.privileged.source_slice import SourceSliceEngine
from bundleInspector.storage.artifact_store import ArtifactStore
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    AssetProvenance,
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
    Severity,
)

_PROJECTOR_KEY = b"val044-projector-key-material-32b!"
_SOURCE_KEY = b"val044-source-engine-key-material-32b"
_PRINCIPAL = "val044-principal"
_POLICY_REVISION = "val044-policy-v1"
_SECRET_CANARY = "VAL044_SECRET_CANARY_7f9a2c6e"
_LOCAL_PATH_CANARY = "C:/Private/VAL044/local-app.js"
_RAW_KEYS = ("val044-local-raw-job", "val044-remote-raw-job")
_TOOLS = (
    "list_authorized_analyses",
    "get_analysis_manifest",
    "query_findings",
    "get_finding_context",
    "get_completeness",
    "get_provenance",
    "get_correlation_neighborhood",
    "get_request_contract",
    "get_flow_path",
    "plan_source_disclosure",
    "get_source_slice",
    "cancel_source_disclosure_plan",
)


@dataclass(frozen=True)
class _ObservedEvidence:
    path: str
    ref: EvidenceRef


@dataclass(frozen=True)
class _Transcript:
    analysis_ref: AnalysisRef
    refs: tuple[_ObservedEvidence, ...]
    ref_payloads: frozenset[str]
    stable_ref_payloads: frozenset[str]
    ref_bindings: frozenset[str]
    paths: frozenset[str]
    serialized: str


class _ReportLoader:
    def __init__(self, reports: dict[str, Report]) -> None:
        self.reports = reports

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        if principal_id != _PRINCIPAL:
            return None
        return self.reports.get(raw_key)


def _source(kind: AnalysisKind) -> bytes:
    label = kind.value
    body = (
        f'const mode = "{label}";\n'
        f'const credential = "{_SECRET_CANARY}";\n'
        'const endpoint = "/api/accounts/${accountId}";\n'
        'fetch(endpoint, {method: "POST", headers: {Authorization: credential}});\n'
        "const tainted = location.hash;\n"
        "const propagated = `${tainted}`;\n"
        "document.body.innerHTML = propagated;\n"
        "console.log(mode);\n"
    )
    padding = "".join(
        f'const inertPadding{index:02d} = "validation-padding-{index:02d}-'
        '0123456789abcdef0123456789abcdef";\n'
        for index in range(24)
    )
    return (body + padding).encode()


def _request_contract() -> dict[str, object]:
    return {
        "method": "post",
        "url": "https://app.example/api/accounts/${accountId}?include=roles",
        "headers": {
            "Authorization": f"Bearer {_SECRET_CANARY}",
            "X-Client": "bundleinspector",
        },
        "auth": {
            "scheme": "bearer",
            "in": "header",
            "header": "Authorization",
        },
        "query_params": {"include": "roles", "locale": "en"},
        "body": {
            "kind": "json",
            "shape": {"displayName": "string", "role": "string", "active": "boolean"},
            "raw_preview": _SECRET_CANARY,
        },
        "content_type": "application/json",
        "confidence": "high",
        "notes": ["resolved endpoint template", "authorization slot detected"],
    }


def _finding(
    *,
    finding_id: str,
    title: str,
    category: Category,
    evidence: Evidence,
    extracted_value: str,
    value_type: str | None = None,
    metadata: dict[str, object] | None = None,
) -> Finding:
    return Finding(
        id=finding_id,
        rule_id=f"val044-{category.value}",
        category=category,
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        title=title,
        description="VAL-044 evidence transcript fixture",
        evidence=evidence,
        extracted_value=extracted_value,
        value_type=value_type,
        metadata=metadata or {},
    )


def _report(
    *,
    kind: AnalysisKind,
    raw_key: str,
    asset: JSAsset,
) -> Report:
    prefix = kind.value

    def evidence(line: int) -> Evidence:
        return Evidence(
            file_url=asset.url,
            file_hash=asset.content_hash,
            line=line,
        )
    endpoint = _finding(
        finding_id=f"raw-{prefix}-endpoint-id",
        title=f"VAL-044 {prefix} endpoint",
        category=Category.ENDPOINT,
        evidence=evidence(4),
        extracted_value="/api/accounts/${accountId}",
        value_type="api_endpoint",
        metadata={"method": "POST", "request_contract": _request_contract()},
    )
    flow = _finding(
        finding_id=f"raw-{prefix}-flow-id",
        title=f"VAL-044 {prefix} flow",
        category=Category.SINK,
        evidence=evidence(7),
        extracted_value="location.hash -> innerHTML",
        value_type="taint_flow",
        metadata={
            "flow_path": [
                f"source: location.hash with {_SECRET_CANARY}",
                "propagates through template interpolation",
                "propagates through assignment",
                "reaches document.body",
                "sink: innerHTML assignment",
            ],
            "source_kind": "location.hash",
            "source_line": 5,
            "sink": "innerHTML",
            "sink_line": 7,
            "sink_attr": "innerHTML",
            "sink_source": "document.body",
            "confirmed": True,
            "evidence": "confirmed",
        },
    )
    support = _finding(
        finding_id=f"raw-{prefix}-support-id",
        title=f"VAL-044 {prefix} supporting endpoint",
        category=Category.ENDPOINT,
        evidence=evidence(3),
        extracted_value="/api/support",
        value_type="api_endpoint",
        metadata={"method": "GET"},
    )
    secret = _finding(
        finding_id=f"raw-{prefix}-secret-id",
        title=f"VAL-044 {prefix} detected credential",
        category=Category.SECRET,
        evidence=evidence(2),
        extracted_value=_SECRET_CANARY,
        value_type="generic_secret",
    )
    secret.masked_value = "[MASKED]"
    correlations = [
        Correlation(
            id=f"raw-{prefix}-correlation-taint",
            edge_type=EdgeType.TAINT,
            source_finding_id=endpoint.id,
            target_finding_id=flow.id,
            confidence=Confidence.HIGH,
            reasoning="request data reaches a client-side sink",
        ),
        Correlation(
            id=f"raw-{prefix}-correlation-file",
            edge_type=EdgeType.SAME_FILE,
            source_finding_id=flow.id,
            target_finding_id=support.id,
            confidence=Confidence.MEDIUM,
            reasoning="same analyzed asset",
        ),
    ]
    completeness = AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL,
        issues=[
            CompletenessIssue(
                code="crawl_cap_reached",
                stage="crawl",
                message="bounded crawl frontier",
                affected_count=1,
            ),
            CompletenessIssue(
                code="parse_incomplete",
                stage="parse",
                message="bounded parser fallback",
                affected_count=2,
            ),
            CompletenessIssue(
                code="correlation_graph_truncated",
                stage="correlate",
                message="bounded graph frontier",
                affected_count=3,
            ),
        ],
    )
    report = Report(
        id=f"raw-{prefix}-report-id",
        job_id=raw_key,
        seed_urls=["https://app.example"] if kind is AnalysisKind.REMOTE else [],
        assets=[asset],
        findings=[endpoint, flow, support, secret],
        correlations=correlations,
        completeness=completeness,
    )
    report.compute_summary()
    return report


async def _prepare_reports(cache_dir: Path) -> dict[str, Report]:
    reports: dict[str, Report] = {}
    specifications = (
        (
            AnalysisKind.LOCAL,
            _RAW_KEYS[0],
            f"file:///{_LOCAL_PATH_CANARY}",
            AssetSource.LOCAL,
            LoadMethod.LOCAL_FILE,
        ),
        (
            AnalysisKind.REMOTE,
            _RAW_KEYS[1],
            "https://app.example/assets/remote-app.js",
            AssetSource.STATIC,
            LoadMethod.SCRIPT_TAG,
        ),
    )
    for kind, raw_key, asset_url, source, load_method in specifications:
        store = ArtifactStore(cache_dir / raw_key / "artifacts")
        original = _source(kind).replace(b" = ", b"=")
        normalized = _source(kind)
        original_hash, _ = await store.store_js(original, asset_url)
        normalized_hash, _ = await store.store_js(normalized, asset_url)
        asset = JSAsset(
            id=f"raw-{kind.value}-asset-id",
            url=asset_url,
            content_hash=original_hash,
            normalized_hash=normalized_hash,
            content=normalized,
            size=len(normalized),
            language_hint="javascript",
            source=source,
            initiator=asset_url,
            load_context=asset_url,
            load_method=load_method,
            is_first_party=True,
            parse_success=True,
            ast_hash="a" * 16,
            provenance=[
                AssetProvenance(
                    url=asset_url,
                    initiator=asset_url,
                    load_context=asset_url,
                    method=load_method,
                )
            ],
        )
        await store.store_asset_meta(asset)
        reports[raw_key] = _report(kind=kind, raw_key=raw_key, asset=asset)
    return reports


def _service(cache_dir: Path, reports: dict[str, Report]) -> PassiveMCPService:
    gateway = JobArtifactGateway(cache_dir=cache_dir, raw_keys=_RAW_KEYS)
    grant = PrivilegedGrant(
        principal_id=_PRINCIPAL,
        tier=GrantTier.PASSIVE,
        analysis_ids=_RAW_KEYS,
        permitted_tools=_TOOLS,
        expiry_epoch_seconds=10**12,
        nonce="val044-grant",
        policy_revision=_POLICY_REVISION,
    )
    engine = SourceSliceEngine(
        signing_key=_SOURCE_KEY,
        principal_id=_PRINCIPAL,
        policy_revision=_POLICY_REVISION,
        provider=gateway,
        ledger=SourceDisclosureLedger(),
    )
    return PassiveMCPService(
        grant=grant,
        projector=PrivilegedAnalysisProjector(_PROJECTOR_KEY),
        loader=_ReportLoader(reports),
        bindings=(
            PassiveAnalysisBinding(raw_key=_RAW_KEYS[0], analysis_kind=AnalysisKind.LOCAL),
            PassiveAnalysisBinding(raw_key=_RAW_KEYS[1], analysis_kind=AnalysisKind.REMOTE),
        ),
        clock=lambda: 1_000,
        slice_engine=engine,
        slice_resolver=gateway,
    )


def _collect_evidence(value: object, *, path: str) -> tuple[_ObservedEvidence, ...]:
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json")
    found: list[_ObservedEvidence] = []
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}" if path else str(key)
            if key == "evidence_ref":
                found.append(
                    _ObservedEvidence(
                        path=child_path,
                        ref=EvidenceRef.model_validate(child),
                    )
                )
            else:
                found.extend(_collect_evidence(child, path=child_path))
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            found.extend(_collect_evidence(child, path=f"{path}[{index}]"))
    return tuple(found)


def _ref_payload(ref: EvidenceRef) -> str:
    return json.dumps(ref.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))


def _ref_binding_payload(observed: _ObservedEvidence) -> str:
    binding = observed.ref.model_dump(mode="json", exclude={"scoped_evidence_digest"})
    return json.dumps(
        {"path": observed.path, "binding": binding},
        sort_keys=True,
        separators=(",", ":"),
    )


def _assert_ref_scope(ref: EvidenceRef, analysis_ref: AnalysisRef) -> None:
    assert ref.matches_analysis(analysis_ref)
    assert re.fullmatch(r"[0-9a-f]{32,64}", ref.scoped_evidence_digest)
    assert (ref.coordinate_space is None) is (ref.span is None)
    if ref.span is not None:
        assert ref.span[1] > ref.span[0]


def _assert_subject(
    ref: EvidenceRef,
    *,
    finding_id: str | None,
    asset_ref: str | None,
) -> None:
    assert ref.matches_subject(finding_id=finding_id, asset_ref=asset_ref)


def _assert_unique(values: list[object]) -> None:
    assert len(values) == len(set(values))


def _assert_cursor_safe(cursor: str, forbidden: tuple[str, ...]) -> None:
    assert all(value not in cursor for value in forbidden)
    padded = cursor + "=" * (-len(cursor) % 4)
    decoded = base64.urlsafe_b64decode(padded)
    assert all(value.encode("utf-8") not in decoded for value in forbidden)


async def _analysis_id(service: PassiveMCPService, kind: AnalysisKind) -> str:
    analyses = await service.list_authorized_analyses(limit=10)
    selected = [item.analysis_id for item in analyses if item.analysis_kind is kind]
    assert len(selected) == 1
    return selected[0]


async def _run_transcript(
    service: PassiveMCPService,
    *,
    kind: AnalysisKind,
    alternate_order: bool,
    run_token: str,
) -> _Transcript:
    analysis_id = await _analysis_id(service, kind)
    manifest = await service.get_analysis_manifest(analysis_id)
    analysis_ref = manifest.ref
    assert analysis_ref.analysis_kind is kind
    _assert_subject(manifest.evidence_ref, finding_id=None, asset_ref=None)

    outputs: list[BaseModel] = [manifest]
    observations: list[_ObservedEvidence] = list(
        _collect_evidence(manifest, path="manifest")
    )
    cursors: list[str] = []
    volatile_disclosure_paths: set[str] = set()

    query_pages = []
    query_cursor: str | None = None
    finding_ids: list[str] = []
    while True:
        page = await service.query_findings(
            analysis_id,
            limit=1,
            cursor=query_cursor,
            expected_analysis_revision=analysis_ref.analysis_revision,
        )
        assert page.analysis_ref == analysis_ref
        query_pages.append(page)
        outputs.append(page)
        observations.extend(
            _collect_evidence(page, path=f"query[{len(query_pages) - 1}]")
        )
        for summary in page.findings:
            _assert_subject(
                summary.evidence_ref,
                finding_id=summary.finding_id,
                asset_ref=summary.asset_ref,
            )
            finding_ids.append(summary.finding_id)
        query_cursor = page.next_cursor
        if query_cursor is None:
            break
        cursors.append(query_cursor)
    assert len(query_pages) > 1
    assert len(finding_ids) == query_pages[0].total
    _assert_unique(finding_ids)

    summaries = {
        summary.title: summary
        for page in query_pages
        for summary in page.findings
    }
    endpoint_summary = next(
        summary
        for summary in summaries.values()
        if summary.title.startswith(f"VAL-044 {kind.value} endpoint")
    )
    flow_summary = summaries[f"VAL-044 {kind.value} flow"]
    assert endpoint_summary.asset_ref is not None
    endpoint_context = await service.get_finding_context(
        analysis_id,
        endpoint_summary.finding_id,
        expected_analysis_revision=analysis_ref.analysis_revision,
    )
    flow_context = await service.get_finding_context(
        analysis_id,
        flow_summary.finding_id,
        expected_analysis_revision=analysis_ref.analysis_revision,
    )
    for label, context in (("endpoint", endpoint_context), ("flow", flow_context)):
        context_path = f"context.{label}"
        assert context.analysis_ref == analysis_ref
        expected_subject = {
            "finding_id": context.summary.finding_id,
            "asset_ref": context.summary.asset_ref,
        }
        _assert_subject(context.evidence_ref, **expected_subject)
        _assert_subject(context.summary.evidence_ref, **expected_subject)
        for index, link in enumerate(context.links):
            _assert_subject(link.evidence_ref, **expected_subject)
            if link.component is FindingComponent.SOURCE_SLICE:
                volatile_disclosure_paths.update(
                    {
                        f"{context_path}.evidence_ref",
                        f"{context_path}.links[{index}].evidence_ref",
                    }
                )
        outputs.append(context)
        observations.extend(_collect_evidence(context, path=context_path))

    request_pages = []
    request_cursor: str | None = None
    request_items: list[tuple[str, str]] = []
    while True:
        page = await service.get_request_contract(
            analysis_id,
            endpoint_summary.finding_id,
            limit=2,
            cursor=request_cursor,
            expected_analysis_revision=analysis_ref.analysis_revision,
        )
        assert page.analysis_ref == analysis_ref
        page_refs = _collect_evidence(page, path=f"request[{len(request_pages)}]")
        for observed in page_refs:
            _assert_subject(
                observed.ref,
                finding_id=endpoint_summary.finding_id,
                asset_ref=endpoint_summary.asset_ref,
            )
        request_pages.append(page)
        outputs.append(page)
        observations.extend(page_refs)
        request_items.extend(("header", field.name) for field in page.headers)
        request_items.extend(("query", field.name) for field in page.query_params)
        request_items.extend(("body", field.name) for field in page.body.fields)
        request_items.extend(("note", note) for note in page.notes)
        request_cursor = page.next_cursor
        if request_cursor is None:
            break
        cursors.append(request_cursor)
    assert len(request_pages) > 1
    assert len(request_items) == request_pages[0].total
    _assert_unique(request_items)

    flow_pages = []
    flow_cursor: str | None = None
    flow_orders: list[int] = []
    while True:
        page = await service.get_flow_path(
            analysis_id,
            flow_summary.finding_id,
            direction="forward",
            max_steps=2,
            cursor=flow_cursor,
            expected_analysis_revision=analysis_ref.analysis_revision,
        )
        assert page.analysis_ref == analysis_ref
        page_refs = _collect_evidence(page, path=f"flow[{len(flow_pages)}]")
        for observed in page_refs:
            _assert_subject(
                observed.ref,
                finding_id=flow_summary.finding_id,
                asset_ref=flow_summary.asset_ref,
            )
        flow_pages.append(page)
        outputs.append(page)
        observations.extend(page_refs)
        flow_orders.extend(step.order for step in page.steps)
        flow_cursor = page.next_cursor
        if flow_cursor is None:
            break
        cursors.append(flow_cursor)
    assert len(flow_pages) > 1
    assert flow_orders == list(range(flow_pages[0].total))
    _assert_unique(flow_orders)

    provenance_pages = []
    provenance_cursor: str | None = None
    provenance_records: list[tuple[str, str, str]] = []
    provenance_subjects = (
        endpoint_summary.asset_ref,
        endpoint_summary.finding_id,
    )
    if alternate_order:
        provenance_subjects = tuple(reversed(provenance_subjects))
    while True:
        page = await service.get_provenance(
            analysis_id,
            subject_ids=provenance_subjects,
            limit=1,
            cursor=provenance_cursor,
            expected_analysis_revision=analysis_ref.analysis_revision,
        )
        assert page.analysis_ref == analysis_ref
        _assert_subject(page.evidence_ref, finding_id=None, asset_ref=None)
        for record in page.records:
            _assert_subject(
                record.evidence_ref,
                finding_id=None,
                asset_ref=record.asset_ref,
            )
            provenance_records.append(
                (record.asset_ref, record.kind.value, record.evidence_digest)
            )
        provenance_pages.append(page)
        outputs.append(page)
        observations.extend(
            _collect_evidence(page, path=f"provenance[{len(provenance_pages) - 1}]")
        )
        provenance_cursor = page.next_cursor
        if provenance_cursor is None:
            break
        cursors.append(provenance_cursor)
    assert len(provenance_pages) > 1
    assert len(provenance_records) == provenance_pages[0].total
    _assert_unique(provenance_records)

    completeness_pages = []
    completeness_cursor: str | None = None
    completeness_issues: list[tuple[str, str]] = []
    while True:
        page = await service.get_completeness(
            analysis_id,
            limit=1,
            cursor=completeness_cursor,
            expected_analysis_revision=analysis_ref.analysis_revision,
        )
        assert page.analysis_ref == analysis_ref
        _assert_subject(page.evidence_ref, finding_id=None, asset_ref=None)
        completeness_issues.extend((issue.code.value, issue.stage.value) for issue in page.issues)
        completeness_pages.append(page)
        outputs.append(page)
        observations.extend(
            _collect_evidence(page, path=f"completeness[{len(completeness_pages) - 1}]")
        )
        completeness_cursor = page.next_cursor
        if completeness_cursor is None:
            break
        cursors.append(completeness_cursor)
    assert len(completeness_pages) > 1
    assert len(completeness_issues) == completeness_pages[0].total
    _assert_unique(completeness_issues)

    neighborhood_pages = []
    neighborhood_cursor: str | None = None
    neighborhood_nodes: list[str] = []
    neighborhood_edges: list[str] = []
    neighborhood_refs = (endpoint_summary.finding_id, flow_summary.finding_id)
    if alternate_order:
        neighborhood_refs = tuple(reversed(neighborhood_refs))
    while True:
        page = await service.get_correlation_neighborhood(
            analysis_id,
            refs=neighborhood_refs,
            max_hops=3,
            max_nodes=1,
            max_edges=1,
            cursor=neighborhood_cursor,
            expected_analysis_revision=analysis_ref.analysis_revision,
        )
        assert page.analysis_ref == analysis_ref
        _assert_subject(page.evidence_ref, finding_id=None, asset_ref=None)
        for node in page.nodes:
            _assert_subject(
                node.evidence_ref,
                finding_id=node.finding_ref,
                asset_ref=node.asset_ref,
            )
            neighborhood_nodes.append(node.finding_ref)
        for edge in page.edges:
            _assert_subject(edge.evidence_ref, finding_id=None, asset_ref=None)
            neighborhood_edges.append(edge.edge_id)
        neighborhood_pages.append(page)
        outputs.append(page)
        observations.extend(
            _collect_evidence(page, path=f"neighborhood[{len(neighborhood_pages) - 1}]")
        )
        neighborhood_cursor = page.next_cursor
        if neighborhood_cursor is None:
            break
        cursors.append(neighborhood_cursor)
    assert len(neighborhood_pages) > 1
    _assert_unique(neighborhood_nodes)
    _assert_unique(neighborhood_edges)
    assert len(neighborhood_nodes) + len(neighborhood_edges) == neighborhood_pages[0].total

    source_link = next(
        link
        for link in endpoint_context.links
        if link.component is FindingComponent.SOURCE_SLICE
    )
    assert source_link.anchor is not None
    plan = await service.plan_source_disclosure(
        analysis_id,
        candidates=(
            DisclosureCandidate(
                slice_anchor_id=source_link.anchor,
                before=2,
                after=0,
                max_utf8_bytes=192,
                purpose_code="validation",
            ),
        ),
        idempotency_key=f"{run_token}-plan",
        expected_analysis_revision=analysis_ref.analysis_revision,
    )
    assert len(plan.items) == 1
    assert plan.budget_bytes == min(64 * 1024, plan.total_bytes // 10, plan.total_bytes - 1)
    planned_item = plan.items[0]
    assert planned_item.byte_length <= plan.budget_bytes
    raw_interval = _source(kind)[planned_item.byte_start : planned_item.byte_end]
    assert _SECRET_CANARY.encode() in raw_interval
    source_slice = await service.get_source_slice(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        item_id=planned_item.item_id,
        expected_analysis_revision=analysis_ref.analysis_revision,
    )
    cancel = await service.cancel_source_disclosure_plan(
        analysis_id,
        disclosure_plan_id=plan.plan_id,
        idempotency_key=f"{run_token}-cancel",
        expected_analysis_revision=analysis_ref.analysis_revision,
    )
    assert source_slice.analysis_ref == analysis_ref
    assert source_slice.evidence_ref.finding_id == endpoint_summary.finding_id
    assert source_slice.evidence_ref.asset_ref in {None, endpoint_summary.asset_ref}
    assert source_slice.evidence_ref.coordinate_space == "normalized_utf8"
    assert source_slice.evidence_ref.span == (source_slice.byte_start, source_slice.byte_end)
    assert source_slice.evidence_ref.scoped_evidence_digest == source_slice.scoped_digest
    assert re.fullmatch(r"[0-9a-f]{32}", source_slice.scoped_digest)
    assert source_slice.start_line == 2
    assert source_slice.end_line == 4
    assert _SECRET_CANARY not in source_slice.text
    assert source_slice.redacted is True
    assert source_slice.disclosure_committed_bytes == planned_item.byte_length
    assert source_slice.disclosure_remaining_bytes == (
        plan.budget_bytes - planned_item.byte_length
    )
    assert cancel.plan_id == plan.plan_id
    outputs.extend((plan, source_slice, cancel))
    observations.extend(_collect_evidence(source_slice, path="source_slice"))
    volatile_disclosure_paths.add("source_slice.evidence_ref")

    for observed in observations:
        _assert_ref_scope(observed.ref, analysis_ref)
        expected_length = 32 if observed.path == "source_slice.evidence_ref" else 64
        assert len(observed.ref.scoped_evidence_digest) == expected_length

    paths = frozenset(observed.path for observed in observations)
    required_path_fragments = (
        "manifest.evidence_ref",
        ".findings[",
        "context.endpoint.evidence_ref",
        "context.endpoint.summary.evidence_ref",
        ".links[",
        "request[0].evidence_ref",
        ".headers[",
        ".query_params[",
        ".body.evidence_ref",
        ".body.fields[",
        "flow[0].evidence_ref",
        ".source.evidence_ref",
        ".sink.evidence_ref",
        ".steps[",
        "provenance[0].evidence_ref",
        ".records[",
        "completeness[0].evidence_ref",
        "neighborhood[0].evidence_ref",
        ".nodes[",
        ".edges[",
        "source_slice.evidence_ref",
    )
    for fragment in required_path_fragments:
        assert any(fragment in path for path in paths), fragment

    for marker in (".headers[", ".query_params[", ".body.fields[", ".steps[", ".nodes[", ".edges[", ".records["):
        digests = [
            observed.ref.scoped_evidence_digest
            for observed in observations
            if marker in observed.path
        ]
        assert digests
        _assert_unique(digests)

    forbidden = (
        *_RAW_KEYS,
        _LOCAL_PATH_CANARY,
        _SECRET_CANARY,
        *(f"raw-{candidate.value}-{suffix}" for candidate in AnalysisKind for suffix in (
            "asset-id",
            "endpoint-id",
            "flow-id",
            "support-id",
            "secret-id",
            "report-id",
            "correlation-taint",
            "correlation-file",
        )),
    )
    serialized = json.dumps(
        [output.model_dump(mode="json") for output in outputs],
        sort_keys=True,
        separators=(",", ":"),
    )
    assert all(value not in serialized for value in forbidden)
    for cursor in cursors:
        _assert_cursor_safe(cursor, forbidden)

    payloads = frozenset(_ref_payload(observed.ref) for observed in observations)
    stable_payloads = frozenset(
        _ref_payload(observed.ref)
        for observed in observations
        if observed.path not in volatile_disclosure_paths
    )
    bindings = frozenset(_ref_binding_payload(observed) for observed in observations)
    assert payloads
    assert stable_payloads
    assert volatile_disclosure_paths < paths
    return _Transcript(
        analysis_ref=analysis_ref,
        refs=tuple(observations),
        ref_payloads=payloads,
        stable_ref_payloads=stable_payloads,
        ref_bindings=bindings,
        paths=paths,
        serialized=serialized,
    )


async def test_val044_local_remote_evidence_refs_are_resolvable_and_revision_bound(
    tmp_path: Path,
) -> None:
    reports = await _prepare_reports(tmp_path)

    initial: dict[AnalysisKind, _Transcript] = {}
    for kind in (AnalysisKind.LOCAL, AnalysisKind.REMOTE):
        normal = await _run_transcript(
            _service(tmp_path, reports),
            kind=kind,
            alternate_order=False,
            run_token=f"{kind.value}-normal",
        )
        reordered = await _run_transcript(
            _service(tmp_path, reports),
            kind=kind,
            alternate_order=True,
            run_token=f"{kind.value}-normal",
        )
        assert reordered.analysis_ref == normal.analysis_ref
        assert reordered.stable_ref_payloads == normal.stable_ref_payloads
        assert reordered.ref_bindings == normal.ref_bindings
        assert reordered.paths == normal.paths
        initial[kind] = normal

    assert initial[AnalysisKind.LOCAL].ref_payloads.isdisjoint(
        initial[AnalysisKind.REMOTE].ref_payloads
    )

    for kind, raw_key in zip((AnalysisKind.LOCAL, AnalysisKind.REMOTE), _RAW_KEYS, strict=True):
        report = reports[raw_key]
        report.findings[0].title = f"VAL-044 {kind.value} endpoint after semantic revision"

    for kind in (AnalysisKind.LOCAL, AnalysisKind.REMOTE):
        current = await _run_transcript(
            _service(tmp_path, reports),
            kind=kind,
            alternate_order=True,
            run_token=f"{kind.value}-revised",
        )
        old = initial[kind]
        assert current.analysis_ref.analysis_id == old.analysis_ref.analysis_id
        assert current.analysis_ref.analysis_revision != old.analysis_ref.analysis_revision
        assert current.analysis_ref.projection_revision != old.analysis_ref.projection_revision
        assert current.ref_payloads.isdisjoint(old.ref_payloads)
