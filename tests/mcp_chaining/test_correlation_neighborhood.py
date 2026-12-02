"""get_correlation_neighborhood projection + service wiring (sub-increment 2f-2).

Bounded, deterministic BFS over the correlation graph. Guarantees: internal ``Correlation.metadata`` is
never projected; expansion honours hop/node/edge budgets and reports truncation; cycles are flagged.
"""

from __future__ import annotations

import base64
import hashlib
import json
from time import perf_counter

import pytest
from pydantic import ValidationError

from bundleInspector.mcp_server.contract.analysis import AnalysisKind, EvidenceRef
from bundleInspector.mcp_server.contract.neighborhood import (
    EDGE_TYPE_REASONING,
    NeighborhoodEdge,
    NeighborhoodEdgeType,
    NeighborhoodNode,
)
from bundleInspector.mcp_server.privileged.grant import GrantTier, PrivilegedGrant
from bundleInspector.mcp_server.privileged.projector import PrivilegedAnalysisProjector
from bundleInspector.mcp_server.privileged.redact import strip_local_paths
from bundleInspector.mcp_server.privileged.service import (
    PassiveAnalysisBinding,
    PassiveMCPService,
    PassiveResourceUnavailable,
)
from bundleInspector.storage.models import (
    Category,
    Cluster,
    Confidence,
    Correlation,
    EdgeType,
    Evidence,
    Finding,
    Report,
    Severity,
)
from tests.mcp_chaining.wire_helpers import success_data

KEY = b"k" * 32
RAW_KEY = "job-1"
PRINCIPAL = "alice"
SECRET_NOTE = "LEAKME-internal-metadata"
VALID_CORRELATION_REF = f"priv-correlation-{'C' * 24}"
VALID_SOURCE_REF = f"priv-finding-{'A' * 24}"
VALID_TARGET_REF = f"priv-finding-{'B' * 24}"


def _edge_evidence_ref() -> EvidenceRef:
    return EvidenceRef(
        analysis_id="analysis-1",
        analysis_revision="revision-1",
        projection_revision="projection-1",
        scoped_evidence_digest="a" * 64,
    )


def _finding(fid: str) -> Finding:
    return Finding(
        id=fid, rule_id=f"r-{fid}", category=Category.ENDPOINT, severity=Severity.MEDIUM,
        confidence=Confidence.HIGH, title=f"t-{fid}",
        evidence=Evidence(file_url="https://ex.com/a.js", file_hash="h", line=1),
        extracted_value=f"/api/{fid}",
    )


def _edge(cid: str, src: str, dst: str, kind: EdgeType) -> Correlation:
    return Correlation(
        id=cid, edge_type=kind, source_finding_id=src, target_finding_id=dst,
        confidence=Confidence.MEDIUM, reasoning="related", metadata={"internal_note": SECRET_NOTE},
    )


def _report() -> Report:
    findings = [_finding(f"f{i}") for i in range(1, 6)]
    # f1-f2-f3 form a triangle (cycle); f3-f4-f5 a tail.
    correlations = [
        _edge("c12", "f1", "f2", EdgeType.SAME_FILE),
        _edge("c23", "f2", "f3", EdgeType.IMPORT),
        _edge("c31", "f3", "f1", EdgeType.CALL_CHAIN),
        _edge("c34", "f3", "f4", EdgeType.TAINT),
        _edge("c45", "f4", "f5", EdgeType.CONFIG),
    ]
    clusters = [Cluster(id="cl1", name="grp", description="d", finding_ids=["f1", "f2"])]
    report = Report(id="job-1-rep", job_id=RAW_KEY, findings=findings, correlations=correlations, clusters=clusters)
    report.compute_summary()
    return report


class _Loader:
    def __init__(self) -> None:
        self._report = _report()

    async def get_report(self, raw_key: str, principal_id: str) -> Report | None:
        return self._report if principal_id == PRINCIPAL and raw_key == RAW_KEY else None


def _service() -> PassiveMCPService:
    grant = PrivilegedGrant(
        principal_id=PRINCIPAL, tier=GrantTier.PASSIVE, analysis_ids=(RAW_KEY,),
        permitted_tools=("get_correlation_neighborhood",),
        expiry_epoch_seconds=10**12, nonce="n", policy_revision="p",
    )
    return PassiveMCPService(
        grant=grant, projector=PrivilegedAnalysisProjector(KEY), loader=_Loader(),
        bindings=(PassiveAnalysisBinding(raw_key=RAW_KEY, analysis_kind=AnalysisKind.LOCAL),),
        clock=lambda: 1000,
    )


def _pj() -> PrivilegedAnalysisProjector:
    return PrivilegedAnalysisProjector(KEY)


# --- direct contract ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("edge_type", "reasoning"),
    tuple(EDGE_TYPE_REASONING.items()),
)
def test_neighborhood_edge_accepts_every_exact_type_reason_pair(
    edge_type: NeighborhoodEdgeType,
    reasoning: str,
) -> None:
    edge = NeighborhoodEdge(
        edge_id=VALID_CORRELATION_REF,
        evidence_ref=_edge_evidence_ref(),
        edge_type=edge_type,
        source_ref=VALID_SOURCE_REF,
        target_ref=VALID_TARGET_REF,
        confidence="medium",
        reasoning=reasoning,
    )
    assert edge.reasoning == reasoning


@pytest.mark.parametrize(
    "payload",
    [
        {
            "edge_id": VALID_CORRELATION_REF,
            "edge_type": "same_file",
            "source_ref": VALID_SOURCE_REF,
            "target_ref": VALID_TARGET_REF,
            "confidence": "medium",
        },
        {
            "edge_id": VALID_CORRELATION_REF,
            "edge_type": "same_file",
            "source_ref": VALID_SOURCE_REF,
            "target_ref": VALID_TARGET_REF,
            "confidence": "medium",
            "reasoning": r"same file C:\Users\alice\private",
        },
        {
            "edge_id": VALID_CORRELATION_REF,
            "edge_type": "taint",
            "source_ref": VALID_SOURCE_REF,
            "target_ref": VALID_TARGET_REF,
            "confidence": "medium",
            "reasoning": "findings located in the same asset",
        },
        {
            "edge_id": VALID_CORRELATION_REF,
            "edge_type": "private_edge_canary",
            "source_ref": VALID_SOURCE_REF,
            "target_ref": VALID_TARGET_REF,
            "confidence": "medium",
            "reasoning": "private relationship",
        },
    ],
)
def test_neighborhood_edge_rejects_missing_unknown_or_mismatched_reasoning(
    payload: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        NeighborhoodEdge.model_validate(payload)


@pytest.mark.parametrize(
    "payload",
    [
        {
            "edge_id": r"C:\Users\alice\private",
            "edge_type": "same_file",
            "source_ref": VALID_SOURCE_REF,
            "target_ref": VALID_TARGET_REF,
            "confidence": "medium",
            "reasoning": "findings located in the same asset",
        },
        {
            "edge_id": VALID_CORRELATION_REF,
            "edge_type": "same_file",
            "source_ref": "/home/alice/private",
            "target_ref": VALID_TARGET_REF,
            "confidence": "medium",
            "reasoning": "findings located in the same asset",
        },
        {
            "edge_id": VALID_CORRELATION_REF,
            "edge_type": "same_file",
            "source_ref": VALID_SOURCE_REF,
            "target_ref": VALID_TARGET_REF,
            "confidence": "private-confidence",
            "reasoning": "findings located in the same asset",
        },
    ],
)
def test_neighborhood_edge_rejects_nonopaque_refs_and_classification(
    payload: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        NeighborhoodEdge.model_validate(payload)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("finding_ref", r"C:\Users\alice\private"),
        ("category", "private-category"),
        ("severity", "private-severity"),
        ("confidence", "private-confidence"),
        ("risk_tier", "PRIVATE"),
        ("asset_ref", "/home/alice/private"),
    ],
)
def test_neighborhood_node_rejects_open_structured_values(
    field: str,
    value: str,
) -> None:
    payload: dict[str, object] = {
        "finding_ref": VALID_SOURCE_REF,
        "category": "endpoint",
        "severity": "medium",
        "confidence": "high",
        "risk_tier": "P1",
        "asset_ref": f"priv-asset-{'D' * 24}",
        "hop": 0,
    }
    payload[field] = value
    with pytest.raises(ValidationError):
        NeighborhoodNode.model_validate(payload)


# --- projection --------------------------------------------------------------------------------


def test_neighborhood_expands_with_hops_and_flags_cycle_without_metadata() -> None:
    projector = _pj()
    report = _report()
    view = projector.correlation_neighborhood(
        report, seed_finding_ids=("f1",), analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY, principal_id=PRINCIPAL, max_hops=4,
    )
    hops = {node.finding_ref: node.hop for node in view.nodes}
    fid = {raw: projector.finding_id(raw, RAW_KEY) for raw in ("f1", "f2", "f3", "f4", "f5")}
    assert view.node_count == 5 and view.edge_count == 5
    assert view.has_cycles is True  # f1-f2-f3 triangle
    assert hops[fid["f1"]] == 0 and hops[fid["f4"]] == 2 and hops[fid["f5"]] == 3
    assert all(edge.edge_id.startswith("priv-correlation-") for edge in view.edges)
    # internal correlation metadata must never cross the boundary
    assert SECRET_NOTE not in json.dumps(view.model_dump(mode="json"))






def test_strip_local_paths_preserves_atomic_urls_and_relative_routes() -> None:
    keep_cases = (
        "https://host.example/?next=/home/alice",
        "https://host.example/#/home/alice",
        "https://host.example/api/../home/alice",
        "https://host.example/file:/data/home/alice",
        "http://host.example/root?next=/var/lib#fragment",
        "//host.example/?next=/home/alice",
        "//host.example/#/root",
        "//host.example/api/../home/alice",
        "GET https://host.example/?next=/home/alice failed",
        "redirect //host.example/file:/data/home/alice complete",
        "/api/../home/alice",
        "GET /api/../home/alice failed",
        "/redirect?next=/home/alice",
        "/assets/file:/data/home/alice",
        "/assets/file:/icons/logo.svg",
        "prefix=/assets/file:/icons/logo.svg",
        "https://host.example/assets/file:///home/alice/private",
        "//host.example/assets/file:///home/alice/private",
        "redirect=/next?target=/var/lib",
        "/home",
        "/users/123",
        "/dev/register",
        "GET /dev/register failed",
        "/dev/register?next=/home/alice",
        "profile:/api.example/path",
        "profile:/home/alice/private",
        "myfile://remote/resource",
        "custom-scheme:/var/lib/private",
        "notwebpack:/example/app.js",
        "abcD:/SecretProject/DRIVE_SCHEME_AMBIGUITY/file.txt",
    )
    for value in keep_cases:
        assert strip_local_paths(value) == value, value


@pytest.mark.parametrize(
    "value",
    (
        "%" * 65_536,
        "/" * 65_536,
        ((("%41" * 21_846) + "%4")[:65_536]),
        ((('"ordinary"' * 8_193) + '"')[:65_536]),
    ),
    ids=("bare-percent", "relative-route", "encoded-ordinary", "quoted-ordinary"),
)
def test_strip_local_paths_65k_worst_shapes_are_bounded(value: str) -> None:
    started = perf_counter()
    output = strip_local_paths(value)
    elapsed = perf_counter() - started
    assert elapsed < 5.0, f"65 KiB sanitizer input took {elapsed:.3f}s"
    assert output == value
    assert strip_local_paths(output) == output


def test_graph_cursor_never_exposes_raw_finding_candidate_verifiers() -> None:
    projector = _pj()
    page = projector.correlation_neighborhood(
        _report(),
        seed_finding_ids=("f1",),
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY,
        principal_id=PRINCIPAL,
        policy_revision="policy-v1",
        max_hops=4,
        max_nodes=1,
        max_edges=1,
    )
    assert page.next_cursor is not None
    packed = base64.urlsafe_b64decode(
        page.next_cursor + "=" * (-len(page.next_cursor) % 4)
    )
    payload = json.loads(packed[:-32])
    encoded = json.dumps(payload, sort_keys=True)
    for candidate in ("f1", "f2", "policy-v1", "policy-v2"):
        if candidate.startswith("policy-"):
            assert candidate not in encoded
        assert hashlib.sha256(candidate.encode()).hexdigest()[:16] not in encoded
        assert hashlib.sha256(candidate.encode()).hexdigest()[:32] not in encoded
    assert "resolved_seed_mac" in payload
    assert "resolved_seed_digest" not in payload
    assert "policy_revision_mac" in payload


def test_edge_reasoning_is_a_safe_fixed_phrase_not_raw_metadata() -> None:
    # The raw Correlation.reasoning can embed absolute paths (Windows initiator with spaces), endpoint
    # URLs (upload->XSS taint edges) and import sources; none of it is projected. Instead a fixed,
    # edge-type-derived phrase is emitted, so no path/URL/import detail crosses the boundary.
    projector = _pj()
    report = _report()
    report.correlations[0].reasoning = (
        "Loaded together: initiator:C:\\Users\\John Doe\\proj\\src via /api/v1/upload and file:///etc/x"
    )
    view = projector.correlation_neighborhood(
        report, seed_finding_ids=("f1",), analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY, principal_id=PRINCIPAL, max_hops=4,
    )
    encoded = json.dumps(view.model_dump(mode="json"))
    for leak in ("John", "Doe", "initiator:", "/api/v1/upload", "file:///etc", "\\\\Users", "related"):
        assert leak not in encoded, f"raw reasoning leaked: {leak}"
    same_file = next(edge for edge in view.edges if edge.edge_type == "same_file")
    assert same_file.reasoning == "findings located in the same asset"
    taint = next(edge for edge in view.edges if edge.edge_type == "taint")
    assert taint.reasoning == "connected by a taint data-flow"


def test_projector_emits_all_seven_exact_edge_contracts() -> None:
    findings = [_finding("all-a"), _finding("all-b")]
    correlations = [
        _edge(f"edge-{edge_type.value}", "all-a", "all-b", edge_type)
        for edge_type in EdgeType
    ]
    report = Report(
        id="job-1-rep",
        job_id=RAW_KEY,
        findings=findings,
        correlations=correlations,
    )
    report.compute_summary()
    view = _pj().correlation_neighborhood(
        report,
        seed_finding_ids=("all-a",),
        analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY,
        principal_id=PRINCIPAL,
        max_hops=1,
    )
    assert {edge.edge_type for edge in view.edges} == set(NeighborhoodEdgeType)
    assert all(
        edge.reasoning == EDGE_TYPE_REASONING[edge.edge_type]
        for edge in view.edges
    )


def test_acyclic_multi_seed_component_is_not_flagged_as_cyclic() -> None:
    # Two seeds joined by a single edge form a tree (no cycle). Membership-based detection would flag a
    # false cycle; union-find must not. Regression for the 2f-review has_cycles false positive.
    findings = [_finding("gA"), _finding("gB")]
    correlations = [_edge("g", "gA", "gB", EdgeType.SAME_FILE)]
    clusters = [Cluster(id="clg", name="g", description="d", finding_ids=["gA", "gB"])]
    report = Report(
        id="job-1-rep", job_id=RAW_KEY, findings=findings, correlations=correlations, clusters=clusters
    )
    report.compute_summary()
    projector = _pj()
    view = projector.correlation_neighborhood(
        report, seed_finding_ids=("gA", "gB"), analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY, principal_id=PRINCIPAL, max_hops=4,
    )
    assert view.node_count == 2 and view.edge_count == 1
    assert view.has_cycles is False


def test_edge_type_filter_restricts_expansion() -> None:
    projector = _pj()
    report = _report()
    view = projector.correlation_neighborhood(
        report, seed_finding_ids=("f1",), analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY, principal_id=PRINCIPAL, max_hops=4,
        allowed_edge_types=frozenset({"same_file"}),
    )
    assert view.edge_count == 1  # only f1-f2
    assert {edge.edge_type for edge in view.edges} == {"same_file"}
    assert view.node_count == 2


def test_hop_and_node_budgets_bound_and_truncate() -> None:
    projector = _pj()
    report = _report()
    one_hop = projector.correlation_neighborhood(
        report, seed_finding_ids=("f1",), analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY, principal_id=PRINCIPAL, max_hops=1,
    )
    fids = {node.finding_ref for node in one_hop.nodes}
    assert projector.finding_id("f4", RAW_KEY) not in fids  # f4 is 2 hops away
    capped = projector.correlation_neighborhood(
        report, seed_finding_ids=("f1",), analysis_kind=AnalysisKind.LOCAL,
        raw_analysis_key=RAW_KEY, principal_id=PRINCIPAL, max_hops=4, max_nodes=2,
    )
    assert capped.node_count == 2 and capped.truncated is True


# --- service wiring ----------------------------------------------------------------------------


async def test_service_resolves_finding_correlation_and_cluster_seeds() -> None:
    service = _service()
    projector = _pj()
    analysis_id = projector.analysis_id(RAW_KEY)
    by_finding = await service.get_correlation_neighborhood(
        analysis_id, refs=(projector.finding_id("f1", RAW_KEY),), max_hops=4
    )
    by_correlation = await service.get_correlation_neighborhood(
        analysis_id, refs=(projector.correlation_id("c34", RAW_KEY),), max_hops=4
    )
    by_cluster = await service.get_correlation_neighborhood(
        analysis_id, refs=(projector.cluster_id("cl1", RAW_KEY),), max_hops=4
    )
    assert by_finding.node_count == 5  # whole connected component
    assert by_correlation.node_count == 5  # seeds f3,f4 reach everything
    assert by_cluster.node_count == 5  # seeds f1,f2
    assert SECRET_NOTE not in json.dumps(by_finding.model_dump(mode="json"))


async def test_service_rejects_bad_refs() -> None:
    service = _service()
    projector = _pj()
    analysis_id = projector.analysis_id(RAW_KEY)
    for refs in (
        (),
        tuple(f"priv-finding-{i}" for i in range(21)),
        ("priv-finding-UNKNOWN0000000000000",),
        ("priv-correlation-é",),
        ("not-a-priv-id",),
    ):
        with pytest.raises(PassiveResourceUnavailable):
            await service.get_correlation_neighborhood(analysis_id, refs=refs)
    with pytest.raises(PassiveResourceUnavailable):
        await service.get_correlation_neighborhood(
            "priv-analysis-UNKNOWN000000000000000", refs=("priv-finding-x",)
        )


async def test_served_correlation_neighborhood() -> None:
    memory = pytest.importorskip("mcp.shared.memory")
    from bundleInspector.mcp_server.privileged.server import create_privileged_server

    projector = _pj()
    analysis_id = projector.analysis_id(RAW_KEY)
    server = create_privileged_server(_service())
    async with memory.create_connected_server_and_client_session(server) as client:
        result = await client.call_tool(
            "get_correlation_neighborhood",
            {"analysis_id": analysis_id, "refs": [projector.finding_id("f1", RAW_KEY)], "max_hops": 4},
        )
        view = success_data(result)
        payload = json.dumps(view)
        assert view["node_count"] == 5 and view["has_cycles"] is True
        assert SECRET_NOTE not in payload
