"""Journal correlation preserves native graph semantics without retaining raw rows."""

from __future__ import annotations

import weakref

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from bundleInspector.classifier.risk_model import RiskClassifier
from bundleInspector.correlator.cluster import ClusterBuilder
from bundleInspector.correlator.graph import Correlator
from bundleInspector.correlator.journal import correlate_journal, transform_journal
from bundleInspector.storage.analysis_finding_journal import (
    AnalysisFindingJournal,
    AnalysisFindingReader,
    JournalFindings,
)
from bundleInspector.storage.models import Category, Confidence, Evidence, Finding, Severity


def _source(tmp_path):
    source = JournalFindings(AnalysisFindingJournal(
        tmp_path / "journal", job_id="correlation-fixture", cipher=AESGCM(b"c" * 32),
    ))
    source.extend(Finding(
        id=f"row-{index:02d}", rule_id="correlation-fixture",
        category=Category.ENDPOINT if index % 3 else Category.SECRET,
        severity=Severity.MEDIUM, confidence=Confidence.HIGH,
        title="same sort prefix", description="identical prefix",
        extracted_value="https://example.test/api/users",
        value_type="api_endpoint" if index % 3 else "secret",
        evidence=Evidence(
            file_url=f"file:///src/{'main' if index < 18 else 'api'}.js",
            file_hash="a" if index < 18 else "b", line=1, column=0,
            snippet="large evidence omitted by graph indexes" * 400,
        ),
        metadata={
            "sort-tie": f"{29 - index:02d}",
            "unused": ["raw-metadata-payload" * 400],
            "load_context": "/shared" if index < 27 else "/late",
            "imports": ["./api"] if index < 18 else [],
            "enclosing_scope": "function:outer" if index % 2 else "function:inner",
            "call_graph": {"function:outer": ["function:inner"]},
        },
    ) for index in reversed(range(30)))
    return source


def test_native_graph_classification_order_and_capped_survivors_match(tmp_path, monkeypatch):
    source = _source(tmp_path)
    original_blocks = source.blocks
    native = list(source)
    expected = Correlator().correlate(native)
    for finding in native:
        RiskClassifier().classify(finding, expected)

    original_get = AnalysisFindingReader.get
    references = {}
    maximum_live = 0

    def observed_get(self, index):
        nonlocal maximum_live
        finding = original_get(self, index)
        references[id(finding)] = weakref.ref(finding)
        maximum_live = max(maximum_live, sum(ref() is not None for ref in references.values()))
        return finding

    monkeypatch.setattr(AnalysisFindingReader, "get", observed_get)
    monkeypatch.setattr("bundleInspector.storage.analysis_finding_journal._READER_CACHE_MAX_RECORDS", 16)
    graph, correlated = correlate_journal(Correlator(), source)
    assert maximum_live <= 17  # sixteen cached rows plus the active comparison operand
    assert not any(ref() is not None for ref in references.values())
    assert source.blocks == original_blocks
    assert all(finding.cluster_id is None and not finding.correlation_ids for finding in source)
    assert graph.telemetry == expected.telemetry
    assert graph.telemetry["cap_dropped"] > 0
    assert [edge.model_dump(exclude={"id"}) for edge in graph.edges] == [
        edge.model_dump(exclude={"id"}) for edge in expected.edges
    ]
    assert graph.clusters == expected.clusters

    classified = transform_journal(correlated, lambda finding: RiskClassifier().classify(finding, graph))
    assert [finding.model_dump() for finding in classified] == [finding.model_dump() for finding in native]


def test_correlation_failure_releases_reader_and_preserves_source(tmp_path, monkeypatch):
    source = _source(tmp_path)
    original_blocks = source.blocks
    references = []

    def fail(_self, views):
        references.append(weakref.ref(views[0].reader.get(views[0].index)))
        views[0].cluster_id = "uncommitted"
        raise RuntimeError("graph interrupted")

    monkeypatch.setattr(Correlator, "_correlate_ordered", fail)
    with pytest.raises(RuntimeError, match="graph interrupted"):
        correlate_journal(Correlator(), source)
    assert not any(ref() is not None for ref in references)
    assert source.blocks == original_blocks
    assert all(finding.cluster_id is None for finding in source)


def test_correlator_releases_native_cluster_and_ambiguity_indexes_after_return(tmp_path, monkeypatch):
    source = _source(tmp_path)
    correlator = Correlator()
    original = correlator._add_import_edges

    def add_ambiguity(graph, by_file):
        correlator._ambiguous_import_resolutions.add(("importer", "./ambiguous", ("one", "two")))
        original(graph, by_file)

    monkeypatch.setattr(correlator, "_add_import_edges", add_ambiguity)
    graph, correlated = correlate_journal(correlator, source)
    assert graph.clusters
    cluster_references = [weakref.ref(cluster) for cluster in graph.clusters]
    assert correlator._cluster_builder._clusters == {}
    assert correlator._ambiguous_import_resolutions == set()
    assert graph.telemetry["ambiguous_imports"] == [
        {"importer": "importer", "source": "./ambiguous", "candidate_targets": ["one", "two"]},
    ]
    assert any(finding.cluster_id for finding in correlated)
    del graph
    assert all(reference() is None for reference in cluster_references)


def test_priority_read_failure_cleans_graph_state_and_closes_journal_reader(tmp_path, monkeypatch):
    source = _source(tmp_path)
    original_blocks = source.blocks
    correlator = Correlator()
    original = Correlator._correlate_ordered
    readers = []
    failure = RuntimeError("priority row unavailable")

    def fail_read(_index):
        raise failure

    def invalidate_after_sort(self, views):
        reader = views[0].reader
        readers.append(reader)
        monkeypatch.setattr(reader, "get", fail_read)
        return original(self, views)

    monkeypatch.setattr(Correlator, "_correlate_ordered", invalidate_after_sort)
    with pytest.raises(RuntimeError) as caught:
        correlate_journal(correlator, source)
    assert caught.value is failure
    assert correlator._active_graph is None
    assert correlator._correlation_cache is None
    assert correlator._finding_priorities == {}
    assert correlator._ambiguous_import_resolutions == set()
    assert correlator._cluster_builder._clusters == {}
    assert readers[0]._journal is None and not readers[0]._cache
    assert source.blocks == original_blocks
    assert all(finding.cluster_id is None for finding in source)


def test_failed_cluster_build_releases_native_partial_index(tmp_path, monkeypatch):
    source = _source(tmp_path)
    correlator = Correlator()
    builder = correlator._cluster_builder
    original = builder.build
    failure = RuntimeError("cluster interrupted")

    def fail_after_build(findings):
        original(findings)
        assert builder._clusters
        raise failure

    monkeypatch.setattr(builder, "build", fail_after_build)
    with pytest.raises(RuntimeError) as caught:
        correlate_journal(correlator, source)
    assert caught.value is failure
    assert builder._clusters == {}
    assert correlator._active_graph is None and correlator._correlation_cache is None
    assert all(finding.cluster_id is None for finding in source)


def test_custom_cluster_builder_retains_its_own_contract(tmp_path):
    class CustomBuilder(ClusterBuilder):
        pass

    correlator = Correlator()
    custom = CustomBuilder()
    correlator._cluster_builder = custom
    graph, _correlated = correlate_journal(correlator, _source(tmp_path))
    assert list(custom._clusters.values()) == graph.clusters
    assert all(custom._clusters[cluster.id] is cluster for cluster in graph.clusters)
