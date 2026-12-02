"""Package graph indexes retain native ordering, joins and derived failures."""

import pytest

from bundleInspector.reporter import dashboard_viewmodel as native
from bundleInspector.reporter.package_html_graphs import build_graphs
from bundleInspector.reporter.package_html_index import HTMLIndex
from bundleInspector.reporter.streaming import iter_json_chunks
from bundleInspector.storage.models import (
    AssetProvenance,
    Category,
    Cluster,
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

_A = "https://example.test/app.js"
_B = "https://example.test/worker.js"
_HASH = "a" * 12 + "1" * 52


def _finding(identity, category, kind, value, *, file=_A, digest=_HASH, line=1, metadata=None):
    return Finding(
        id=identity, rule_id="fixture", category=category, severity=Severity.HIGH,
        confidence=Confidence.HIGH, title="Graph fixture", value_type=kind, extracted_value=value,
        evidence=Evidence(file_url=file, file_hash=digest, line=line, snippet="const userKey: value"),
        metadata=metadata or {},
    )


def _report():
    other_hash = "a" * 12 + "2" * 52
    findings = [
        _finding("endpoint-0", Category.ENDPOINT, "api_endpoint", "/api/users/1?shared=first&a=two", metadata={"method": "GET"}),
        _finding("endpoint-1", Category.ENDPOINT, "api_endpoint", "/api/users/${id}?shared=second&id=shadow",
                 metadata={"method": "POST", "observed_at_runtime": True}),
        _finding("runtime", Category.ENDPOINT, "api_endpoint", "/api/users/2", digest=other_hash, metadata={"method": "GET"}),
        _finding("sink", Category.SINK, "dom_html_sink", "innerHTML", line=20),
        _finding("flow", Category.SINK, "taint_flow", "flow", line=20, metadata={
            "sink_line": 20.0, "sink": "innerHTML", "source_kind": "location.hash", "source_line": 2,
            "flow_path": ["source", "sink"],
        }),
        _finding("upload-0", Category.UPLOAD, "file_input", "upload", line=5),
        _finding("upload-1", Category.UPLOAD, "file_input", "upload", line=5),
        _finding("duplicate-sink", Category.SINK, "dom_attr_sink", "old", line=99),
        _finding("duplicate-sink", Category.SINK, "dom_attr_sink", "src", file=_B, digest="b" * 64, line=31),
    ]
    findings[2].rule_id = "runtime_observed_endpoint"
    definitions = [
        ("z", EdgeType.IMPORT, "endpoint-1", "duplicate-sink", {"import_source": "./worker.js"}),
        ("a", EdgeType.SAME_FILE, "duplicate-sink", "endpoint-1", {}),
        ("confirmed", EdgeType.TAINT, "upload-0", "sink", {}),
        ("candidate-1", EdgeType.TAINT, "upload-0", "duplicate-sink", {}),
        ("candidate-2", EdgeType.TAINT, "upload-1", "duplicate-sink", {}),
        ("reverse", EdgeType.RUNTIME, "duplicate-sink", "endpoint-1", {"context": "worker"}),
        ("chain", EdgeType.CALL_CHAIN, "endpoint-1", "duplicate-sink", {"chain": ["first", None, "last"]}),
        ("ignored", EdgeType.ENV, "endpoint-0", "duplicate-sink", {}),
        ("missing", EdgeType.IMPORT, "absent", "duplicate-sink", {"import_source": "missing"}),
    ]
    correlations = [Correlation(id=identity, edge_type=edge, source_finding_id=source, target_finding_id=target,
                                confidence=Confidence.HIGH, reasoning=f"reason {identity}", metadata=metadata)
                    for identity, edge, source, target, metadata in definitions]
    provenance = AssetProvenance(url=_A, initiator="entry", load_context="page", method=LoadMethod.DYNAMIC_IMPORT)
    return Report(
        id="graphs", job_id="job", seed_urls=["https://example.test"], findings=findings,
        assets=[
            JSAsset(url=_A, content_hash=_HASH, provenance=[provenance, provenance], load_context="z-page"),
            JSAsset(url=_A, content_hash=_HASH, is_first_party=False, load_context="a-page"),
            JSAsset(url=_A, content_hash=other_hash), JSAsset(url=_A, content_hash=""),
            JSAsset(url="https://example.test/clean.js", content_hash="c" * 64),
        ],
        correlations=correlations,
        clusters=[Cluster(id="group", name="Duplicate members", finding_ids=["duplicate-sink", "absent", "duplicate-sink", "endpoint-0"])],
    )


def _encoded(value):
    return "".join(iter_json_chunks(value, ensure_ascii=False))


def _expected(report):
    errors = []
    runtime = native._build_static_runtime(report, errors)
    fuzzing = native._build_fuzzing(report, errors)
    graph = native._build_correlation_graph(report, errors)
    files = native._build_file_graph(report, errors)
    api = native._build_api_map(report, errors)
    chain_data = native._build_taint_chains(report, errors)
    return {"api_map": api, "chains": chain_data, "graph": graph, "file_graph": files,
            "static_runtime": runtime, "fuzzing": fuzzing, "derived_errors": errors}


def _build(index, report):
    index.execute("CREATE TABLE findings (ordinal INTEGER PRIMARY KEY,payload BLOB)").close()
    index.execute("CREATE TABLE finding_ids (id BLOB PRIMARY KEY,ordinal INTEGER) WITHOUT ROWID").close()
    for ordinal, finding in enumerate(report.findings):
        index.execute("INSERT INTO findings VALUES (?,?)", (ordinal, index.dump(finding.model_dump(mode="json")))).close()
        index.execute("INSERT INTO finding_ids VALUES (?,?) ON CONFLICT(id) DO UPDATE SET ordinal=excluded.ordinal",
                      (index.key(finding.id), ordinal)).close()
    counts = {kind: len(getattr(report, kind)) for kind in ("assets", "findings", "correlations", "clusters")}
    header = report.model_copy(update={kind: [] for kind in counts})

    def records(kind):
        for record in getattr(report, kind):
            yield record.model_copy(deep=True)

    return build_graphs(index, header, records=records, counts=counts)


@pytest.mark.parametrize("kind", ["empty", "rich"])
def test_graph_sections_preserve_native_bytes_and_repeatable_nested_views(kind):
    report = Report(id="empty", job_id="job") if kind == "empty" else _report()
    expected = _expected(report)
    with HTMLIndex() as index:
        actual = _build(index, report)
        index.finish()
        assert _encoded(actual) == _encoded(expected)
        assert _encoded(actual) == _encoded(expected)
        if kind == "rich":
            assert list(actual["graph"]["clusters"][0]["finding_indexes"]) == [8, 8, 0]
            assert list.__len__(actual["graph"]["clusters"][0]["finding_indexes"]) == 0
            assert actual["file_graph"]["nodes"][1]["asset_index"] is None
            assert len(actual["chains"][0]["uploads"]) == 2
            assert list.__len__(actual["chains"][0]["uploads"]) == 0


def test_saved_flow_card_opens_the_same_finding_in_native_and_packaged_html():
    from tests.test_reporter.test_semantic_report_contract import _recorded_flow_report

    report = _recorded_flow_report()
    decoy = report.findings[0].model_copy(update={"id": "other", "value_type": "dom_html_sink", "metadata": {}})
    report.findings.insert(0, decoy)
    expected = _expected(report)
    assert expected["chains"][0]["finding_index"] == 1
    with HTMLIndex() as index:
        actual = _build(index, report)
        index.finish()
        assert _encoded(actual["chains"]) == _encoded(expected["chains"])


def test_nested_same_route_and_same_edge_members_are_not_materialized():
    report = _report()
    endpoint = report.findings[0]
    report.findings[0:1] = [endpoint.model_copy(deep=True) for _ in range(48)]
    report.correlations = [report.correlations[0].model_copy(deep=True) for _ in range(48)]
    expected = _expected(report)
    with HTMLIndex() as index:
        actual = _build(index, report)
        index.finish()
        assert _encoded(actual) == _encoded(expected)
        route = actual["api_map"]["(relative)"]["routes"]["api"]["children"]["users"]["children"]["{id}"]
        assert len(route["finding_indexes"]) == 50
        assert list.__len__(route["finding_indexes"]) == 0
        assert len(actual["graph"]["edges"][0]["correlation_ids"]) == 48
        assert list.__len__(actual["graph"]["edges"][0]["correlation_ids"]) == 0


@pytest.mark.parametrize("failure", ["method", "sink_line", "chain_sort", "wordlist"])
def test_native_derived_error_types_and_other_sections_survive(failure):
    report = _report()
    if failure == "method":
        report.findings[0].metadata["method"] = None
    elif failure == "sink_line":
        report.findings[4].metadata["sink_line"] = [20]
    elif failure == "chain_sort":
        other = report.findings[4].model_copy(deep=True)
        report.findings[4].metadata["source_line"] = {"a": 1}
        other.metadata["source_line"] = {"b": 2}
        report.findings.append(other)
    else:
        report.findings[0].metadata["parameters"] = ["valid", 7]
    expected = _expected(report)
    assert expected["derived_errors"]
    with HTMLIndex() as index:
        actual = _build(index, report)
        index.finish()
        assert _encoded(actual) == _encoded(expected)


def test_chain_metadata_comparisons_only_consider_relevant_sort_ties():
    report = _report()
    first = report.findings[4]
    first.metadata["sink_line"] = True
    first.evidence.line = 1
    other = first.model_copy(deep=True)
    other.id = "other-flow"
    other.evidence.file_url = "https://example.test/z-file.js"
    other.metadata["sink_line"] = "non-numeric-line"
    other.metadata["sink"] = {"valid": "when no comparison is needed"}
    report.findings.append(other)
    expected = _expected(report)
    assert not any(error["component"] == "chains" for error in expected["derived_errors"])
    with HTMLIndex() as index:
        actual = _build(index, report)
        index.finish()
        assert _encoded(actual) == _encoded(expected)


def test_graph_index_write_failure_is_not_a_derived_error(monkeypatch):
    report = _report()
    with HTMLIndex() as index:
        execute = index.execute

        def fail(statement, parameters=()):
            if statement.startswith("INSERT OR IGNORE INTO hg_files"):
                raise OSError("fixture graph index write failure")
            return execute(statement, parameters)

        monkeypatch.setattr(index, "execute", fail)
        with pytest.raises(OSError, match="fixture graph index write failure"):
            _build(index, report)
