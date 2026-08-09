"""Adversarial completeness, fairness, and work-bound regressions for correlation."""

from __future__ import annotations

import time

import pytest

from bundleInspector.correlator.graph import CorrelationGraph, Correlator
from bundleInspector.storage.models import (
    Category,
    Confidence,
    EdgeType,
    Evidence,
    Finding,
    Severity,
)


def _finding(
    finding_id: str,
    file_url: str,
    *,
    category: Category = Category.ENDPOINT,
    file_hash: str | None = None,
    imports: list[str] | None = None,
    line: int = 1,
    metadata: dict[str, object] | None = None,
    severity: Severity = Severity.MEDIUM,
    value_type: str = "test",
) -> Finding:
    finding_metadata = dict(metadata or {})
    finding_metadata["imports"] = imports or finding_metadata.get("imports", [])
    return Finding(
        id=finding_id,
        rule_id=f"rule-{finding_id}",
        category=category,
        severity=severity,
        confidence=Confidence.HIGH,
        title=finding_id,
        evidence=Evidence(
            file_url=file_url,
            file_hash=file_hash or f"hash:{file_url}",
            line=line,
        ),
        extracted_value=f"/api/{finding_id}",
        value_type=value_type,
        metadata=finding_metadata,
    )


def _import_targets(graph: CorrelationGraph, source_id: str) -> set[str]:
    return {
        edge.target_id
        for edge in graph.edges
        if edge.edge_type == EdgeType.IMPORT
        and edge.source_id == source_id
        and not str(edge.metadata.get("import_source", "")).startswith("transitive:")
    }


@pytest.mark.parametrize(
    "source,target",
    [
        (
            "https://cdn.example/assets/chunk.js",
            "https://cdn.example/assets/chunk.js",
        ),
        (
            "https://cdn.example:443/assets/chunk.js?v=7#module",
            "https://cdn.example/assets/chunk.js?cache=1",
        ),
        (
            "//cdn.example/assets/chunk.js",
            "https://cdn.example/assets/chunk.js",
        ),
        (
            "file:///workspace/src/chunk.js",
            "file:///workspace/src/chunk.js",
        ),
    ],
)
def test_exact_absolute_import_selects_origin_and_path(
    source: str,
    target: str,
) -> None:
    findings = [
        _finding("source", "https://app.example/app.js", imports=[source]),
        _finding("target", target),
        _finding("same-path-other-origin", "https://other.example/assets/chunk.js"),
    ]

    graph = Correlator().correlate(findings)

    assert _import_targets(graph, "source") == {"target"}
    assert graph.telemetry["ambiguous_imports"] == []


def test_unmatched_absolute_import_never_falls_back_to_other_origin_basename() -> None:
    graph = Correlator().correlate([
        _finding(
            "source",
            "https://app.example/app.js",
            imports=["https://missing.example/assets/chunk.js"],
        ),
        _finding("wrong-origin", "https://other.example/assets/chunk.js"),
    ])

    assert _import_targets(graph, "source") == set()
    assert graph.telemetry["ambiguous_imports"] == []


def _run_import_resolution(
    import_source: str,
    *,
    work_limit: int,
) -> tuple[list[str], dict[str, object]]:
    correlator = Correlator(traversal_work_limit=work_limit)
    graph = CorrelationGraph()
    correlator._active_graph = graph
    correlator._correlation_cache = {}
    importer = "file:///src/app.js"
    urls = (importer, "file:///src/other.js", "file:///src/target.js")
    aliases = {url: correlator._build_file_aliases(url) for url in urls}
    try:
        with correlator._traversal_scope("direct_dependency"):
            resolved = correlator._resolve_import_targets_uncached(
                import_source,
                importer,
                aliases,
            )
    finally:
        correlator._correlation_cache = None
        correlator._active_graph = None
    traversal = graph.telemetry["traversal"]
    assert isinstance(traversal, dict)
    return resolved, traversal


@pytest.mark.parametrize(
    (
        "import_source",
        "work_limit",
        "expected_targets",
        "expected_work",
        "expected_cap_hits",
        "expected_dropped",
    ),
    [
        ("./target", 2, [], 2, 1, 1),
        ("./target", 3, ["file:///src/target.js"], 3, 0, 0),
        ("./target", 4, ["file:///src/target.js"], 3, 0, 0),
        ("./missing", 5, [], 5, 1, 1),
        ("./missing", 6, [], 6, 0, 0),
    ],
)
def test_indexed_import_resolution_preserves_ordered_scan_budget_accounting(
    import_source: str,
    work_limit: int,
    expected_targets: list[str],
    expected_work: int,
    expected_cap_hits: int,
    expected_dropped: int,
) -> None:
    resolved, telemetry = _run_import_resolution(
        import_source,
        work_limit=work_limit,
    )

    assert resolved == expected_targets
    assert telemetry["work"] == expected_work
    assert telemetry["work_cap_hits"] == expected_cap_hits
    assert telemetry["work_frontier_dropped_lower_bound"] == expected_dropped


def _run_runtime_paths(
    direct_edges: dict[str, list[tuple[str, str]]],
    *,
    work_limit: int,
    max_depth: int = 5,
    max_paths_per_target: int = 3,
) -> tuple[dict[str, list[list[str]]], dict[str, object]]:
    correlator = Correlator(traversal_work_limit=work_limit)
    graph = CorrelationGraph()
    correlator._active_graph = graph
    try:
        resolved = correlator._collect_runtime_execution_paths_uncached(
            "root",
            direct_edges,
            {},
            max_depth=max_depth,
            max_paths_per_target=max_paths_per_target,
        )
    finally:
        correlator._active_graph = None
    traversal = graph.telemetry["traversal"]
    assert isinstance(traversal, dict)
    return resolved, traversal


@pytest.mark.parametrize(
    ("candidate_count", "expected_work", "expected_cap_hits"),
    [(2, 2, 0), (3, 3, 0), (4, 3, 1)],
)
def test_traversal_work_cap_n_minus_one_n_n_plus_one(
    candidate_count: int,
    expected_work: int,
    expected_cap_hits: int,
) -> None:
    direct = {
        "root": [
            (f"leaf-{index}", f"leaf-{index}")
            for index in range(candidate_count)
        ]
    }

    resolved, telemetry = _run_runtime_paths(
        direct,
        work_limit=3,
        max_depth=1,
    )

    assert len(resolved) == min(candidate_count, 3)
    assert telemetry["work"] == expected_work
    assert telemetry["work_cap_hits"] == expected_cap_hits
    assert telemetry["work_frontier_dropped_lower_bound"] == expected_cap_hits


def test_path_and_depth_caps_are_explicit_and_deterministic() -> None:
    equal_paths = {
        "root": [(f"branch-{index}", f"branch-{index}") for index in range(4)],
        **{
            f"branch-{index}": [("target", "target")]
            for index in range(4)
        },
    }
    chain = {
        f"node-{index}": [(f"node-{index + 1}", f"step-{index}")]
        for index in range(7)
    }
    chain["root"] = [("node-0", "start")]

    paths, path_telemetry = _run_runtime_paths(
        equal_paths,
        work_limit=100,
        max_paths_per_target=3,
    )
    reached, depth_telemetry = _run_runtime_paths(
        chain,
        work_limit=100,
        max_depth=5,
    )

    assert len(paths["target"]) == 3
    assert path_telemetry["path_cap_hits"] == 1
    assert path_telemetry["path_candidates_dropped"] == 1
    assert "node-4" in reached and "node-5" not in reached
    assert depth_telemetry["depth_cap_hits"] == 1
    assert depth_telemetry["depth_frontier_dropped"] == 1


def test_global_edge_budget_preserves_late_critical_partition_and_is_deterministic() -> None:
    findings: list[Finding] = []
    for index in range(50):
        findings.extend([
            _finding(
                f"source-{index:02d}",
                f"file:///sources/source-{index:02d}.js",
                imports=[f"../targets/target-{index:02d}.js"],
            ),
            _finding(
                f"target-{index:02d}",
                f"file:///targets/target-{index:02d}.js",
            ),
        ])
    findings.extend([
        _finding(
            "zz-critical-source",
            "file:///sources/zz-critical.js",
            imports=["../targets/zz-critical-target.js"],
            severity=Severity.CRITICAL,
        ),
        _finding(
            "zz-critical-target",
            "file:///targets/zz-critical-target.js",
            severity=Severity.CRITICAL,
        ),
    ])

    forward = Correlator().correlate(findings)
    reverse = Correlator().correlate(list(reversed(findings)))

    def direct_import_signature(graph: CorrelationGraph) -> list[tuple[str, str]]:
        return sorted(
            (edge.source_id, edge.target_id)
            for edge in graph.edges
            if edge.edge_type == EdgeType.IMPORT
            and not str(edge.metadata.get("import_source", "")).startswith("transitive:")
        )

    assert ("zz-critical-source", "zz-critical-target") in direct_import_signature(forward)
    assert direct_import_signature(forward) == direct_import_signature(reverse)
    assert forward.telemetry == reverse.telemetry


def test_dense_runtime_traversal_has_hard_observable_work_bound() -> None:
    node_count = 160
    direct = {
        f"node-{source}": [
            (f"node-{target}", f"edge-{target}")
            for target in range(node_count)
            if target != source
        ]
        for source in range(node_count)
    }
    direct["root"] = direct.pop("node-0")

    started = time.perf_counter()
    resolved, telemetry = _run_runtime_paths(
        direct,
        work_limit=256,
    )
    elapsed = time.perf_counter() - started

    assert resolved
    assert telemetry["work"] == 256
    assert telemetry["work_cap_hits"] == 1
    assert telemetry["max_frontier"] <= 256
    assert elapsed < 2.0


@pytest.mark.parametrize(
    ("endpoint_hash", "expected_static_edges"),
    [
        ("body-a", True),
        ("body-b", False),
    ],
)
def test_static_same_asset_edges_require_matching_url_and_content_hash(
    endpoint_hash: str,
    expected_static_edges: bool,
) -> None:
    file_url = "https://cdn.example.test/app.js"
    secret = _finding(
        "variant-secret",
        file_url,
        category=Category.SECRET,
        file_hash="body-a",
        line=10,
    )
    endpoint = _finding(
        "variant-endpoint",
        file_url,
        category=Category.ENDPOINT,
        file_hash=endpoint_hash,
        line=11,
        value_type="api_endpoint",
    )

    graph = Correlator().correlate([secret, endpoint])
    pair_edges = [
        edge
        for edge in graph.edges
        if {edge.source_id, edge.target_id} == {secret.id, endpoint.id}
    ]

    assert any(edge.edge_type == EdgeType.SAME_FILE for edge in pair_edges) is expected_static_edges
    assert any(
        edge.edge_type == EdgeType.CALL_CHAIN
        and edge.reasoning == "Secret and endpoint in close proximity"
        for edge in pair_edges
    ) is expected_static_edges


@pytest.mark.parametrize(
    ("callee_hash", "expected_static_edges"),
    [
        ("body-a", True),
        ("body-b", False),
    ],
)
def test_static_call_graph_and_load_context_edges_do_not_cross_content_variants(
    callee_hash: str,
    expected_static_edges: bool,
) -> None:
    file_url = "https://cdn.example.test/runtime.js"
    call_graph = {"function:outer": ["function:inner"]}
    caller = _finding(
        "variant-caller",
        file_url,
        file_hash="body-a",
        metadata={
            "call_graph": call_graph,
            "enclosing_scope": "function:outer",
            "load_context": "/dashboard",
        },
    )
    callee = _finding(
        "variant-callee",
        file_url,
        category=Category.DEBUG,
        file_hash=callee_hash,
        metadata={
            "call_graph": call_graph,
            "enclosing_scope": "function:inner",
            "load_context": "/dashboard",
        },
    )

    graph = Correlator().correlate([caller, callee])
    pair_edges = [
        edge
        for edge in graph.edges
        if edge.source_id == caller.id and edge.target_id == callee.id
    ]

    assert any(
        edge.edge_type == EdgeType.CALL_CHAIN
        and edge.metadata.get("chain") == ["function:outer", "function:inner"]
        for edge in pair_edges
    ) is expected_static_edges
    assert any(
        edge.edge_type == EdgeType.RUNTIME
        and str(edge.metadata.get("context", "")).startswith(
            "load_context_scope_call_chain:"
        )
        for edge in pair_edges
    ) is expected_static_edges


@pytest.mark.parametrize(
    ("sink_hash", "expected_taint"),
    [
        ("body-a", True),
        ("body-b", False),
    ],
)
def test_light_taint_edges_do_not_cross_content_variants(
    sink_hash: str,
    expected_taint: bool,
) -> None:
    file_url = "https://cdn.example.test/upload.js"
    upload = _finding(
        "variant-upload",
        file_url,
        category=Category.UPLOAD,
        file_hash="body-a",
    )
    sink = _finding(
        "variant-sink",
        file_url,
        category=Category.SINK,
        file_hash=sink_hash,
        metadata={
            "sink_attr": "src",
            "sink_source": "response.imageUrl",
        },
        value_type="dom_attr_sink",
    )

    graph = Correlator().correlate([upload, sink])

    assert any(
        edge.edge_type == EdgeType.TAINT
        and edge.source_id == upload.id
        and edge.target_id == sink.id
        for edge in graph.edges
    ) is expected_taint


def test_url_based_import_join_survives_content_variant_partitioning() -> None:
    source = _finding(
        "variant-import-source",
        "file:///src/app.js",
        file_hash="app-body",
        imports=["./api"],
    )
    target = _finding(
        "variant-import-target",
        "file:///src/api.js",
        category=Category.SECRET,
        file_hash="api-body",
    )

    graph = Correlator().correlate([source, target])

    assert any(
        edge.edge_type == EdgeType.IMPORT
        and edge.source_id == source.id
        and edge.target_id == target.id
        for edge in graph.edges
    )


@pytest.mark.parametrize(
    ("call_hash", "expected_call_chain"),
    [
        ("body-a", True),
        ("body-b", False),
    ],
)
def test_inter_module_call_requires_binding_and_invocation_in_same_source_variant(
    call_hash: str,
    expected_call_chain: bool,
) -> None:
    source_url = "file:///src/app.js"
    binding = _finding(
        "variant-binding",
        source_url,
        file_hash="body-a",
        metadata={
            "enclosing_scope": "function:boot",
            "import_bindings": [
                {
                    "source": "./api",
                    "imported": "fetchUsers",
                    "local": "fetchUsers",
                    "kind": "named",
                }
            ],
        },
    )
    invocation = _finding(
        "variant-invocation",
        source_url,
        category=Category.DEBUG,
        file_hash=call_hash,
        metadata={
            "enclosing_scope": "function:boot",
            "scoped_calls": {"function:boot": ["fetchUsers"]},
        },
    )
    target = _finding(
        "variant-call-target",
        "file:///src/api.js",
        category=Category.SECRET,
        file_hash="target-body",
        metadata={
            "enclosing_scope": "function:fetchUsers",
            "exports": ["fetchUsers"],
        },
    )

    graph = Correlator().correlate([binding, invocation, target])

    assert any(
        edge.edge_type == EdgeType.CALL_CHAIN
        and edge.target_id == target.id
        and edge.source_id in {binding.id, invocation.id}
        for edge in graph.edges
    ) is expected_call_chain


@pytest.mark.parametrize(
    ("reachable_hash", "expected_call_chain"),
    [
        ("body-a", True),
        ("body-b", False),
    ],
)
def test_inter_module_call_does_not_cross_target_variant_call_graph(
    reachable_hash: str,
    expected_call_chain: bool,
) -> None:
    source = _finding(
        "variant-target-source",
        "file:///src/app.js",
        file_hash="source-body",
        metadata={
            "enclosing_scope": "function:boot",
            "import_bindings": [
                {
                    "source": "./api",
                    "imported": "fetchUsers",
                    "local": "fetchUsers",
                    "kind": "named",
                }
            ],
            "scoped_calls": {"function:boot": ["fetchUsers"]},
        },
    )
    exported = _finding(
        "variant-exported-target",
        "file:///src/api.js",
        category=Category.DEBUG,
        file_hash="body-a",
        metadata={
            "call_graph": {"function:fetchUsers": ["function:leak"]},
            "enclosing_scope": "function:fetchUsers",
            "export_scopes": {"fetchUsers": ["function:fetchUsers"]},
            "exports": ["fetchUsers"],
        },
    )
    reachable = _finding(
        "variant-reachable-target",
        "file:///src/api.js",
        category=Category.SECRET,
        file_hash=reachable_hash,
        metadata={"enclosing_scope": "function:leak"},
    )

    graph = Correlator().correlate([source, exported, reachable])

    assert any(
        edge.edge_type == EdgeType.CALL_CHAIN
        and edge.source_id == source.id
        and edge.target_id == reachable.id
        for edge in graph.edges
    ) is expected_call_chain


def test_content_variant_partitioning_is_input_order_invariant() -> None:
    file_url = "https://cdn.example.test/app.js"
    findings = [
        _finding(
            "order-secret-a",
            file_url,
            category=Category.SECRET,
            file_hash="body-a",
            line=10,
        ),
        _finding(
            "order-endpoint-a",
            file_url,
            file_hash="body-a",
            line=11,
        ),
        _finding(
            "order-endpoint-b",
            file_url,
            file_hash="body-b",
            line=11,
        ),
    ]

    forward = Correlator().correlate(findings)
    reverse = Correlator().correlate(list(reversed(findings)))

    def signature(graph: CorrelationGraph) -> list[tuple[str, str, str, str]]:
        return sorted(
            (
                edge.source_id,
                edge.target_id,
                edge.edge_type.value,
                edge.reasoning,
            )
            for edge in graph.edges
        )

    assert signature(forward) == signature(reverse)
    assert forward.telemetry == reverse.telemetry
