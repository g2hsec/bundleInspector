"""FIX-R4T2 item 2 end to end: a local analysis never ends without a report because of the 8 MiB
analysis record limit. Uses only issue codes and public behavior, so it runs unchanged on the
pre-change tree (where both tests end in `SpoolLimitError`)."""

from __future__ import annotations

import httpx
import pytest

import bundleInspector.cli as cli
import bundleInspector.core.terminal_analysis as terminal_analysis
from bundleInspector.config import Config
from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage.finding_store import FindingStore
from bundleInspector.storage.report_record_spool import MAX_RECORD_BYTES, _Encoder


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("record-limit fixtures must not use the network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr(httpx.Client, "send", forbidden)


def _dense_bundle(functions: int, name_length: int) -> str:
    """Every function calls the next two, so the file-level `call_graph`, `scoped_calls` and
    `scope_parents` of each finding grow with the function count times the name length."""
    pad = "x" * (name_length - 12)
    names = [f"fn_{pad}_{index:07d}" for index in range(functions)]
    parts = ['fetch("/api/dense-bundle/first", {method: "POST"});']
    for index, name in enumerate(names):
        parts.append(f"function {name}(){{{names[(index + 1) % functions]}();{names[(index + 2) % functions]}();}}")
    parts.append('fetch("/api/dense-bundle/second");')
    return "\n".join(parts) + "\n"


async def _run(paths, config):
    return await cli._run_local_analysis(
        paths=[str(path) for path in paths], recursive=False, include_json=False,
        verbose=False, quiet=True, config=config,
    )


def _record_bytes(finding) -> int:
    encoder = _Encoder(1 << 34)
    encoder.value(finding)
    return len(encoder.data)


async def test_a_dense_bundle_over_the_record_limit_still_ends_with_a_disclosed_report(tmp_path):
    bundle = tmp_path / "dense.js"
    bundle.write_text(_dense_bundle(1800, 800), encoding="utf-8")
    config = Config(
        cache_dir=tmp_path / "cache", temp_dir=tmp_path / "temp", job_id="dense-record-limit",
        performance={"execution": "legacy"}, crawler={"max_file_size": 32 * 1024 * 1024},
    )
    config.parser.resolve_sourcemaps = False

    report = await _run([bundle], config)

    # The file-level metadata alone is over the 8 MiB record limit: no finding of the file can keep
    # it, and the report says so instead of the analysis ending without one.
    findings = list(report.findings)
    assert [finding.extracted_value for finding in findings] == [
        "/api/dense-bundle/first", "/api/dense-bundle/second",
    ]
    assert all(_record_bytes(finding) < MAX_RECORD_BYTES for finding in findings)
    assert all("call_graph" not in finding.metadata for finding in findings)
    dropped = [issue for issue in report.completeness.issues if issue.code == "analysis_file_metadata_dropped"]
    assert [(issue.affected_count, issue.details) for issue in dropped] == [
        (2, {"reason": "journal_record_limit", "record_limit_bytes": MAX_RECORD_BYTES}),
    ]
    assert report.completeness.status == "partial"


async def test_a_final_record_over_the_limit_leaves_the_local_report_unpublished(tmp_path, monkeypatch):
    bundle = tmp_path / "app.js"
    bundle.write_text('fetch("/api/final-record", {method: "POST"});\n', encoding="utf-8")
    config = Config(
        cache_dir=tmp_path / "cache", temp_dir=tmp_path / "temp", job_id="final-record-limit",
        performance={"execution": "isolated"},
    )
    limit = 64 * 1024
    monkeypatch.setattr(journal_module, "MAX_RECORD_BYTES", limit)
    native_inert = terminal_analysis._inert_terminal_finding

    def inert(finding):
        # The inert terminal copy of a final finding no longer fits the record limit.
        copy = native_inert(finding)
        copy.metadata["terminal_fixture"] = "t" * limit
        return copy

    async def forbidden_report_store(*_args, **_kwargs):
        pytest.fail("publication must not pass an unstored terminal checkpoint")

    monkeypatch.setattr(terminal_analysis, "_inert_terminal_finding", inert)
    monkeypatch.setattr(FindingStore, "store_report", forbidden_report_store)

    report = await _run([bundle], config)

    losses = [issue for issue in report.completeness.issues if issue.code == "checkpoint_persistence_failed"]
    assert [(issue.affected_count, issue.details["reason"], issue.details["error_type"]) for issue in losses] == [
        (1, "size_limit", "SpoolLimitError"),
    ]
    assert "report_persistence_failed" in {issue.code for issue in report.completeness.issues}
    assert [finding.extracted_value for finding in report.findings] == ["/api/final-record"]
    assert not list((config.cache_dir / config.job_id / "reports").glob("*.json"))
