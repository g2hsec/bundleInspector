"""Bounded package SARIF preserves native semantics and owns transient indexes."""

import json
import sys
from contextlib import closing

import pytest

from bundleInspector.reporter import package_output, package_sarif, redaction
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.atomic import UnsafePathError, atomic_publish_text_chunks
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.models import Cluster, Report, ReportSummary
from bundleInspector.storage.report_package import AuthenticatedReportPackageV2
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE
from tests.test_reporter import test_package_output as fixtures
from tests.test_reporter.test_renderer_streaming import _report as _semantic_report
from tests.test_reporter.test_stored_output import _tree


def _temporary_indexes(tmp_path, monkeypatch):
    roots = []
    create = package_sarif.tempfile.mkdtemp

    def tracked(*args, **kwargs):
        kwargs["dir"] = tmp_path
        result = create(*args, **kwargs)
        roots.append(result)
        return result

    monkeypatch.setattr(package_sarif.tempfile, "mkdtemp", tracked)
    return roots


async def _snapshot(tmp_path, monkeypatch, *, kind="rich", report=None):
    with monkeypatch.context() as patch:
        if report is not None:
            report.id, report.job_id = "package-report", "package-job"
            report.warnings.append("fixture padding " * 3000)
            report.summary = ReportSummary(total_findings=999, findings_by_category={"stale": 999})
            patch.setattr(fixtures, "_report", lambda _kind: report)
        cache, original, decoded = await fixtures._commit(tmp_path, patch, kind=kind)
    snapshot = await package_output.load_stored_package(cache, original.job_id, original.id)
    assert snapshot is not None
    return cache, snapshot, decoded


@pytest.mark.parametrize("kind", ["rich", "source", "empty"])
async def test_package_sarif_matches_native_authenticated_report(tmp_path, monkeypatch, kind):
    cache, snapshot, decoded = await _snapshot(tmp_path, monkeypatch, kind=kind)
    expected = SARIFReporter(recordwise_redaction=True).generate(decoded)
    before = _tree(cache)
    roots = _temporary_indexes(tmp_path, monkeypatch)
    actual = "".join(package_sarif.iter_package_sarif(snapshot))
    assert actual == expected
    assert (kind not in {"source", "empty"}) == (FAKE_STRIPE_LIVE in actual)
    run = json.loads(actual)["runs"][0]
    assert run["invocations"][0]["executionSuccessful"] is False
    assert len(run["results"]) == len(decoded.findings)
    assert _tree(cache) == before
    assert roots and all(not package_sarif.Path(root).exists() for root in roots)


async def test_duplicate_ids_artifacts_custom_rule_collision_and_order(tmp_path, monkeypatch):
    report = _semantic_report(3)
    report.findings[0].id = "duplicate\x00한글"
    report.findings[1].id = report.findings[0].id
    report.findings[0].rule_id = "custom-one"
    report.findings[1].rule_id = "custom one"
    report.findings[2].rule_id = "another-rule"
    report.assets.append(report.assets[0].model_copy(deep=True))
    unique = report.assets[0].model_copy(deep=True)
    unique.id, unique.url, unique.content_hash = "unique", "https://example.test/unique.js", "b" * 64
    report.assets.append(unique)
    report.findings[2].evidence.file_url = unique.url
    report.findings[2].evidence.file_hash = unique.content_hash
    report.findings[2].evidence.original_file_url = None
    _, snapshot, decoded = await _snapshot(tmp_path, monkeypatch, report=report)
    expected = SARIFReporter(recordwise_redaction=True).generate(decoded)
    actual = "".join(package_sarif.iter_package_sarif(snapshot))
    assert actual == expected
    run = json.loads(actual)["runs"][0]
    assert len(run["artifacts"]) == 3
    assert run["results"][0]["fingerprints"] == run["results"][1]["fingerprints"]
    assert "index" not in run["results"][0]["relatedLocations"][0]["physicalLocation"]["artifactLocation"]
    assert run["results"][2]["locations"][0]["physicalLocation"]["artifactLocation"]["index"] == 2
    custom = run["tool"]["driver"]["rules"][9:]
    assert [rule["id"] for rule in custom] == ["BUNDLEINSPECTOR-CUSTOM-ONE", "BUNDLEINSPECTOR-ANOTHER-RULE"]
    assert custom[0]["shortDescription"]["text"] == decoded.findings[0].title


async def test_no_whole_report_arrays_or_resanitization(tmp_path, monkeypatch):
    _, snapshot, decoded = await _snapshot(tmp_path, monkeypatch)
    expected = SARIFReporter(recordwise_redaction=True).generate(decoded)
    validate = Report.model_validate.__func__
    headers = []

    def header_only(cls, data, *args, **kwargs):
        assert all(data.get(kind, []) == [] for kind in ("assets", "findings", "correlations", "clusters"))
        headers.append(True)
        return validate(cls, data, *args, **kwargs)

    def forbidden(*_args, **_kwargs):
        pytest.fail("package SARIF materialized report arrays or reran sanitization")

    monkeypatch.setattr(Report, "model_validate", classmethod(header_only))
    monkeypatch.setattr(AuthenticatedReportPackageV2, "reconstruct_payload", forbidden)
    monkeypatch.setattr(redaction, "sanitize_report_copy", forbidden)
    monkeypatch.setattr(SARIFReporter, "_prepare_report", forbidden)
    monkeypatch.setattr(SARIFReporter, "_fingerprints", forbidden)
    monkeypatch.setattr(SARIFReporter, "_build_artifact_index", forbidden)
    monkeypatch.setattr(FindingStore, "__init__", forbidden)
    assert "".join(package_sarif.iter_package_sarif(snapshot)) == expected
    assert headers == [True]


async def test_early_close_during_custom_rule_cursor_releases_index(tmp_path, monkeypatch):
    report = _semantic_report(3)
    _, snapshot, _ = await _snapshot(tmp_path, monkeypatch, report=report)
    roots = _temporary_indexes(tmp_path, monkeypatch)
    unraisable = []
    monkeypatch.setattr(sys, "unraisablehook", unraisable.append)
    unused = package_sarif.iter_package_sarif(snapshot)
    unused.close()
    assert roots == []
    chunks = package_sarif.iter_package_sarif(snapshot)
    for part in chunks:
        if "BUNDLEINSPECTOR-CUSTOM-FIXTURE" in part:
            break
    else:
        pytest.fail("custom rule cursor was never entered")
    assert roots and all(package_sarif.Path(root).is_dir() for root in roots)
    chunks.close()
    assert all(not package_sarif.Path(root).exists() for root in roots)
    assert unraisable == []


async def test_index_quota_preserves_previous_output_and_cleans_files(tmp_path, monkeypatch):
    report = _semantic_report(1)
    report.findings[0].id = "large-id-" * 6000
    _, snapshot, _ = await _snapshot(tmp_path, monkeypatch, report=report)
    roots = _temporary_indexes(tmp_path, monkeypatch)
    monkeypatch.setattr(package_sarif, "MAX_INDEX_BYTES", 32 * 1024)
    output = tmp_path / "previous.sarif"
    output.write_text("previous output", encoding="utf-8")
    with pytest.raises(package_sarif.PackageSARIFLimitError), closing(package_sarif.iter_package_sarif(snapshot)) as chunks:
        atomic_publish_text_chunks(output, chunks)
    assert output.read_text(encoding="utf-8") == "previous output"
    assert roots and all(not package_sarif.Path(root).exists() for root in roots)


def test_exact_blob_keys_preserve_surrogates_and_tuple_boundaries(tmp_path, monkeypatch):
    _temporary_indexes(tmp_path, monkeypatch)
    with package_sarif._Index() as index:
        index.add_fingerprint("id\ud800", "one")
        index.add_fingerprint("id\ud800", "last")
        index.add_fingerprint("id\ud801", "other")
        from types import SimpleNamespace

        index.add_asset(SimpleNamespace(url="a\x00b", content_hash="c"), 0)
        index.add_asset(SimpleNamespace(url="a", content_hash="b\x00c"), 1)
        index.finish()
        fingerprints = package_sarif._Fingerprints(index)
        artifacts = package_sarif._Artifacts(index)
        assert fingerprints.get("id\ud800") == "last"
        assert fingerprints.get("id\ud801") == "other"
        assert artifacts.get(("a\x00b", "c")) == 0
        assert artifacts.get(("a", "b\x00c")) == 1
        assert index.connection.execute("PRAGMA page_size").fetchone()[0] == 4096
        assert index.connection.execute("PRAGMA max_page_count").fetchone()[0] == 65536
        assert index.connection.execute("PRAGMA cache_size").fetchone()[0] == -2048
        plan = index.connection.execute("EXPLAIN QUERY PLAN SELECT payload FROM rules ORDER BY ordinal").fetchall()
        assert not any("TEMP B-TREE" in row[3] for row in plan)


def test_ancestor_validation_failure_removes_adopted_directory(tmp_path, monkeypatch):
    roots = _temporary_indexes(tmp_path, monkeypatch)
    identity = package_sarif._directory_identity
    failure = UnsafePathError("fixture ancestor failure")

    def fail_parent(path):
        if roots and path == tmp_path:
            raise failure
        return identity(path)

    monkeypatch.setattr(package_sarif, "_directory_identity", fail_parent)
    with pytest.raises(UnsafePathError) as caught:
        package_sarif._Index()
    assert caught.value is failure
    assert roots and all(not package_sarif.Path(root).exists() for root in roots)


@pytest.mark.parametrize("changed", ["class", "constructor", "late_helper"])
async def test_native_hook_changes_fail_before_custom_callbacks(tmp_path, monkeypatch, changed):
    _, snapshot, _ = await _snapshot(tmp_path, monkeypatch)
    roots = _temporary_indexes(tmp_path, monkeypatch)
    called = []

    def trap(*_args, **_kwargs):
        called.append(True)
        raise AssertionError("changed native callback received report data")

    chunks = package_sarif.iter_package_sarif(snapshot)
    if changed == "class":
        class Replaced(SARIFReporter):
            pass
        monkeypatch.setattr(package_sarif.native, "SARIFReporter", Replaced)
    elif changed == "constructor":
        monkeypatch.setattr(SARIFReporter, "__init__", trap)
    else:
        # The output has begun, and no record of a rule or finding has been read for it.
        started = next(chunks)
        assert started.startswith("{") and started.endswith('"rules": [')
        monkeypatch.setattr(package_sarif.native, "finding_effective_risk_score", trap)
    with pytest.raises(package_sarif.PackageSARIFError), closing(chunks):
        list(chunks)
    assert called == []
    assert all(not package_sarif.Path(root).exists() for root in roots)


async def test_invalid_unused_cluster_is_rejected_before_output(tmp_path, monkeypatch):
    report = _semantic_report(1)
    report.clusters = [Cluster(name="unused")]
    _, snapshot, _ = await _snapshot(tmp_path, monkeypatch, report=report)
    roots = _temporary_indexes(tmp_path, monkeypatch)
    records = AuthenticatedReportPackageV2.iter_records

    def invalid_cluster(self, kind):
        if kind == "clusters":
            yield {"name": ["invalid cluster type"]}
        else:
            yield from records(self, kind)

    monkeypatch.setattr(AuthenticatedReportPackageV2, "iter_records", invalid_cluster)
    with pytest.raises(ValueError, match="record is invalid"), closing(package_sarif.iter_package_sarif(snapshot)) as chunks:
        next(chunks)
    assert roots and all(not package_sarif.Path(root).exists() for root in roots)
