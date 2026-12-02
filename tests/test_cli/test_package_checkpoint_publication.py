"""Package publication completes and retries output without full reconstruction."""

import asyncio

import pytest
from click.testing import CliRunner

from bundleInspector import cli
from bundleInspector.core import publication_resume
from bundleInspector.core.terminal_analysis import capture_terminal_analysis
from bundleInspector.reporter.dashboard_reporter import DashboardReporter
from bundleInspector.reporter.json_reporter import JSONReporter
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.storage.finding_store import (
    FindingStore,
    materialize_report_snapshot,
    read_authenticated_report_snapshot,
)
from bundleInspector.storage.report_package import is_report_package_payload
from bundleInspector.storage.source_redaction_authority import (
    decode_report_with_source_redaction_authority,
)
from bundleInspector.storage.staged_report_payload import StagedReportPayload
from tests.fixtures.fake_secrets import FAKE_STRIPE_LIVE
from tests.test_core.test_publication_resume import forbid_analysis, read_attempt, seed_publication
from tests.test_core.test_terminal_analysis import _checkpoint


def _seed(tmp_path, monkeypatch):
    cache, report, _previous, store = asyncio.run(seed_publication(tmp_path))
    report.warnings.append("ordinary fixture warning " * 1000)
    checkpoint = _checkpoint(capture_terminal_analysis(report))
    asyncio.run(store.store_checkpoint(checkpoint))
    prepare = StagedReportPayload.prepare.__func__

    def force_package(cls, directory, chunks, *, max_bytes):
        return prepare(cls, directory, chunks, max_bytes=8192)

    def forbidden(*_args, **_kwargs):
        pytest.fail("package publication reconstructed the committed Report")

    monkeypatch.setattr(StagedReportPayload, "prepare", classmethod(force_package))
    monkeypatch.setattr(publication_resume, "materialize_report_snapshot", forbidden)
    forbid_analysis(monkeypatch)
    return cache, report, store


def _args(cache, report, output, format):
    return [
        "publish", "--cache-dir", str(cache), "--job-id", report.job_id,
        "--attempt-id", "attempt-one", "--format", format, "--output", str(output),
        "--report-package-quota-mib", "2", "--quiet",
    ]


@pytest.mark.parametrize("format", ["json", "sarif", "html"])
def test_package_checkpoint_output_matches_native_projection_and_acknowledges_commit(
    tmp_path, monkeypatch, format,
):
    cache, report, store = _seed(tmp_path, monkeypatch)
    checkpoint_bytes = store._checkpoint_path.read_bytes()
    output = tmp_path / ("report." + format)
    result = CliRunner().invoke(cli.main, _args(cache, report, output, format))
    assert result.exit_code == 0, result.output
    assert result.output == ""
    record = read_attempt(cache, report)
    native = read_authenticated_report_snapshot(store.base_path, record.report_id)
    assert is_report_package_payload(native.payload) and record.candidate.matches(native.head)
    assert record.binding.package_policy.max_bytes == 2 * 1024 * 1024
    assert record.phase == "committed" and record.output_state == "complete"
    # A small fixture can be reconstructed independently to compare established
    # native presentation. The publication engine's reconstruction is forbidden.
    decoded = decode_report_with_source_redaction_authority(
        materialize_report_snapshot(native, job_path=store.base_path),
        report_head_key=native.report_head_key, authenticated=True,
    )
    reporter = {"json": JSONReporter, "sarif": SARIFReporter, "html": DashboardReporter}[format]()
    assert output.read_bytes() == reporter.generate(decoded).encode()
    assert FAKE_STRIPE_LIVE in output.read_text(encoding="utf-8")
    assert store._checkpoint_path.read_bytes() == checkpoint_bytes


@pytest.mark.parametrize("format", ["sarif", "html"])
def test_failed_package_output_closes_producer_and_retries_without_checkpoint_or_store(
    tmp_path, monkeypatch, format,
):
    from bundleInspector.reporter import package_html, package_sarif

    cache, report, store = _seed(tmp_path, monkeypatch)
    output = tmp_path / ("report." + format)
    output.write_bytes(b"prior complete output")
    args = _args(cache, report, output, format)
    module = package_html if format == "html" else package_sarif
    name = "iter_package_html" if format == "html" else "iter_package_sarif"
    original = getattr(module, name)
    retained, closed = [], []

    def tracked(snapshot, **kwargs):
        def producer():
            try:
                yield from original(snapshot, **kwargs)
            finally:
                closed.append(True)

        chunks = producer()
        retained.append(chunks)
        return chunks

    def failed_writer(_path, chunks, **_kwargs):
        assert next(chunks)
        raise OSError("PRIVATE_PACKAGE_WRITER_FAILURE")

    with monkeypatch.context() as failure:
        failure.setattr(module, name, tracked)
        failure.setattr(cli, "atomic_publish_text_chunks", failed_writer)
        result = CliRunner().invoke(cli.main, args)
    assert result.exit_code == 1
    assert "PRIVATE_PACKAGE_WRITER_FAILURE" not in result.output
    assert FAKE_STRIPE_LIVE not in result.output
    assert len(retained) == 1 and closed == [True] and list(retained[0]) == []
    assert output.read_bytes() == b"prior complete output"
    record = read_attempt(cache, report)
    assert record.phase == "committed" and record.output_state == "failed"
    head = read_authenticated_report_snapshot(store.base_path, record.report_id).head
    store._checkpoint_path.unlink()

    def forbidden(*_args, **_kwargs):
        pytest.fail("committed package retry reopened analysis or repeated storage")

    monkeypatch.setattr(FindingStore, "store_report", forbidden)
    monkeypatch.setattr(publication_resume, "read_authenticated_checkpoint_snapshot", forbidden)
    retried = CliRunner().invoke(cli.main, [*args, "--resume-attempt"])
    assert retried.exit_code == 0, retried.output
    assert read_authenticated_report_snapshot(store.base_path, record.report_id).head == head
    assert read_attempt(cache, report).output_state == "complete"
    assert output.read_bytes() != b"prior complete output"


def test_package_unknown_format_rejection_precedes_storage_and_output_creation(tmp_path):
    cache, output = tmp_path / "absent-cache", tmp_path / "report.html"
    result = CliRunner().invoke(cli.main, [
        "publish", "--cache-dir", str(cache), "--job-id", "job",
        "--format", "csv", "--report-package-quota-mib", "2", "--output", str(output),
    ])
    assert result.exit_code == 2
    assert "Invalid value" in result.output
    assert not cache.exists() and not output.exists()
