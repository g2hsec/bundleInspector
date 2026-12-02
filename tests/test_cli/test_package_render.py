"""Native package machine output bypasses full Report construction and analysis."""

import asyncio

import pytest
from click.testing import CliRunner

import bundleInspector.cli as cli
from bundleInspector.reporter import stored_output
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage import report_package
from bundleInspector.storage.finding_store import FindingStore, read_authenticated_report_snapshot
from bundleInspector.storage.job_repository import JobRepository
from tests.test_cli.test_stored_report_render import _forbid_pipeline
from tests.test_reporter.test_stored_output import _tree
from tests.test_storage.test_report_package_integration import _force_package, _large_report


def _seed(tmp_path, monkeypatch, format="json"):
    report = _large_report("v2")
    cache = tmp_path / "cache"
    JobRepository(cache).register_owner(report.job_id, "local")
    root = cache / report.job_id
    asyncio.run(FindingStore(root).store_report(report))
    restored = asyncio.run(stored_output.load_stored_report(cache, report.job_id))
    reporter = {"json": JSONReporter, "sarif": SARIFReporter, "html": DashboardReporter}[format]()
    expected = reporter.generate(restored.report)
    _force_package(monkeypatch)
    asyncio.run(FindingStore(
        root, stream_reports=True, report_package_max_bytes=2 * 1024 * 1024,
    ).store_report(report))
    snapshot = read_authenticated_report_snapshot(root, report.id, expected_job_id=report.job_id)
    assert snapshot is not None
    directory = root / "report-packages" / snapshot.head.commit_nonce
    return cache, report, expected, directory


def _forbid_materialization(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("package rendering materialized a full Report")

    monkeypatch.setattr(report_package.AuthenticatedReportPackageV2, "reconstruct_payload", forbidden)
    monkeypatch.setattr(stored_output, "load_stored_report", forbidden)
    _forbid_pipeline(monkeypatch)


@pytest.mark.parametrize("format", ["json", "sarif", "html"])
def test_cli_package_output_matches_v1_without_materialization_or_writes(
    tmp_path, monkeypatch, format,
):
    cache, report, expected, _directory = _seed(tmp_path, monkeypatch, format)
    before = _tree(cache)
    _forbid_materialization(monkeypatch)
    output = tmp_path / ("package." + format)
    result = CliRunner().invoke(cli.main, [
        "render", "--cache-dir", str(cache), "--job-id", report.job_id,
        "--report-id", report.id, "--format", format, "--output", str(output), "--quiet",
    ])
    assert result.exit_code == 0, result.output
    assert result.output == ""
    assert output.read_text(encoding="utf-8") == expected
    assert _tree(cache) == before


@pytest.mark.parametrize("format", ["json", "sarif"])
def test_late_package_page_change_preserves_previous_output_and_fixed_error(
    tmp_path, monkeypatch, format,
):
    cache, report, _expected, directory = _seed(tmp_path, monkeypatch, format)
    _forbid_materialization(monkeypatch)
    page = next(directory.glob("findings-*.json"))
    output = tmp_path / ("previous." + format)
    output.write_bytes(b"previous complete output")
    publish = cli.atomic_publish_text_chunks

    def mutate_after_preparation(path, chunks, *, on_prepared=None):
        def changed():
            iterator = iter(chunks)
            yield next(iterator)
            page.write_bytes(b"PRIVATE_DAMAGED_PACKAGE")
            yield from iterator

        return publish(path, changed(), on_prepared=on_prepared)

    monkeypatch.setattr(cli, "atomic_publish_text_chunks", mutate_after_preparation)
    result = CliRunner().invoke(cli.main, [
        "render", "--cache-dir", str(cache), "--job-id", report.job_id,
        "--format", format, "--output", str(output),
    ])
    assert result.exit_code == 1
    assert "Stored report rendering failed" in result.output
    assert "PRIVATE_DAMAGED_PACKAGE" not in result.output
    assert report.findings[0].extracted_value not in result.output
    assert output.read_bytes() == b"previous complete output"
    assert not list(tmp_path.glob(output.name + ".*.tmp"))


def test_package_sarif_writer_failure_closes_retained_producer(tmp_path, monkeypatch):
    from bundleInspector.reporter import package_sarif

    cache, report, _expected, _directory = _seed(tmp_path, monkeypatch, "sarif")
    _forbid_materialization(monkeypatch)
    before = _tree(cache)
    output = tmp_path / "previous.sarif"
    output.write_bytes(b"previous complete output")
    render = package_sarif.iter_package_sarif
    retained = []
    closed = []

    def tracked(snapshot):
        def producer():
            try:
                yield from render(snapshot)
            finally:
                closed.append(True)

        chunks = producer()
        retained.append(chunks)
        return chunks

    def failed_writer(_path, chunks, *, on_prepared=None):
        assert next(chunks)
        raise OSError("PRIVATE_DISK_FAILURE")

    monkeypatch.setattr(package_sarif, "iter_package_sarif", tracked)
    monkeypatch.setattr(cli, "atomic_publish_text_chunks", failed_writer)
    result = CliRunner().invoke(cli.main, [
        "render", "--cache-dir", str(cache), "--job-id", report.job_id,
        "--format", "sarif", "--output", str(output),
    ])
    assert result.exit_code == 1
    assert "Stored report rendering failed" in result.output
    assert "PRIVATE_DISK_FAILURE" not in result.output
    assert closed == [True] and len(retained) == 1
    assert output.read_bytes() == b"previous complete output"
    assert _tree(cache) == before
