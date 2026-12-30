"""FIX-R4T2 item 2 in the scan pipeline: journal record-limit degradations are disclosed, persisted
with the checkpoints that reference them, restored on resume, and never make the terminal
checkpoint differ from the published report."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx
import pytest

import bundleInspector.core.orchestrator as orchestration
import bundleInspector.core.terminal_analysis as terminal_analysis
from bundleInspector.config import Config
from bundleInspector.core.report_budget import (
    ANALYSIS_FILE_METADATA_DROPPED_CODE,
    FILE_METADATA_ELIDED_CODE,
    FILE_METADATA_REF_KEY,
    FINDINGS_DROPPED_CODE,
)
from bundleInspector.core.report_finalizer import REPORT_PERSISTENCE_FAILED_CODE
from bundleInspector.core.terminal_analysis import reconstruct_terminal_report
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage.analysis_finding_journal import JournalFindings
from bundleInspector.storage.models import (
    Category,
    Confidence,
    Evidence,
    Finding,
    JSAsset,
    Severity,
)

_LIMIT = 16 * 1024


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("record-limit fixtures must not use the network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr(httpx.Client, "send", forbidden)


def _owner(tmp_path, execution="legacy"):
    return orchestration.Orchestrator(Config(
        cache_dir=tmp_path / "cache", temp_dir=tmp_path / "temp",
        job_id="record-limit-scan", performance={"execution": execution},
        crawler={"use_headless": False},
    ))


def _finding(name, asset, *, graph=0, own=0):
    metadata: dict = {"rule_note": name}
    if graph:
        metadata["call_graph"] = {"fn_" + "g" * graph: ["callee"]}
    return Finding(
        id=f"finding-{name}", rule_id="record-limit", category=Category.ENDPOINT,
        severity=Severity.LOW, confidence=Confidence.HIGH, title=f"finding {name}",
        extracted_value=f"/api/{name}",
        evidence=Evidence(file_url=asset.url, file_hash=asset.content_hash, line=1, snippet="s" * own),
        metadata=metadata, created_at=datetime(2026, 12, 1, tzinfo=timezone.utc),
    )


def _assets(count):
    return [JSAsset(
        id=f"asset-{index}", url=f"https://example.test/{index}.js", content_hash=str(index + 1) * 64,
    ) for index in range(count)]


def _issues(issues, *codes):
    return sorted(
        (issue.code, issue.affected_count, issue.details.get("reason"))
        for issue in issues if issue.code in codes
    )


async def test_analysis_degradations_are_checkpointed_and_restored_once_on_resume(tmp_path, monkeypatch):
    owner = _owner(tmp_path)
    assets = _assets(3)

    async def worker_results(_task, payloads, **_kwargs):
        results = []
        for index, asset, *_rest in payloads:
            findings = [_finding(f"{index}-a", asset, graph=_LIMIT + 1), _finding(f"{index}-b", asset)]
            if index == 1:
                findings.append(_finding(f"{index}-huge", asset, own=_LIMIT + 1))
            results.append((index, True, [], None, "fixture", findings, [], {}, ()))
        return results

    monkeypatch.setattr(orchestration, "_parallel_workers", lambda: 1)
    monkeypatch.setattr(orchestration, "_run_bounded_process_batches", worker_results)
    monkeypatch.setattr(journal_module, "MAX_RECORD_BYTES", _LIMIT)
    rows = await owner._stage_analyze(assets)

    assert type(rows) is JournalFindings
    assert [finding.id for finding in rows] == [
        "finding-0-a", "finding-0-b", "finding-1-a", "finding-1-b", "finding-2-a", "finding-2-b",
    ]
    assert all("call_graph" not in finding.metadata for finding in rows)
    expected = [
        (ANALYSIS_FILE_METADATA_DROPPED_CODE, 3, "journal_record_limit"),
        (FINDINGS_DROPPED_CODE, 1, "journal_record_limit"),
    ]
    checkpoint = await owner._finding_store.get_checkpoint(referenced_findings=True)
    codes = (ANALYSIS_FILE_METADATA_DROPPED_CODE, FINDINGS_DROPPED_CODE)
    assert _issues(checkpoint.completeness.issues, *codes) == expected
    assert _issues(owner._build_completeness().issues, *codes) == expected

    # A killed run resumes from that checkpoint: the issues come back once, with the same counts,
    # and its findings are the stored (already reduced) records, so nothing is counted again.
    resumed = _owner(tmp_path)
    resumed.config.resume = True
    loaded = await resumed._load_checkpoint([])
    assert loaded is not None
    restored = await resumed._checkpoint_findings(loaded)
    assert [finding.id for finding in restored] == [finding.id for finding in rows]
    assert _issues(resumed._build_completeness().issues, *codes) == expected
    assert resumed._finding_store.drain_analysis_finding_degradation() is None


async def _report_stage(tmp_path, monkeypatch, *, grow):
    """Run the report stage of a journal scan whose records stay within a 16 KiB limit until `grow`
    ("finalization": the report's finalized second finding, "terminal": every inert terminal copy)
    makes them larger."""
    import bundleInspector.core.journal_report as journal_report

    monkeypatch.setattr(journal_module, "MAX_RECORD_BYTES", _LIMIT)
    owner = _owner(tmp_path, "isolated")
    owner._artifact_store = None
    assets = _assets(1)
    source = JournalFindings(await owner._finding_store.create_analysis_finding_journal(owner.job_id))
    # Finalization leaves equal file-level metadata to the first finding; a second finding with values
    # of its own keeps them, so the grown record is over the limit.
    second = 4097 if grow == "finalization" else 4096
    source.extend([_finding("first", assets[0], graph=4096), _finding("second", assets[0], graph=second)])
    assert owner._finding_store.drain_analysis_finding_degradation() is None
    published = []

    async def persist(report, **_options):
        published.append(report)
        return True

    monkeypatch.setattr(owner, "_persist_report", persist)
    if grow == "finalization":
        native_annotations = journal_report._finalize_finding_annotations

        def annotations(finding):
            counts = native_annotations(finding)
            if finding.id == "finding-second":
                finding.metadata["finalization_fixture"] = "n" * (13 * 1024)
            return counts

        monkeypatch.setattr(journal_report, "_finalize_finding_annotations", annotations)
    else:
        native_inert = terminal_analysis._inert_terminal_finding

        def inert(finding):
            copy = native_inert(finding)
            copy.metadata["terminal_fixture"] = "t" * _LIMIT
            return copy

        monkeypatch.setattr(terminal_analysis, "_inert_terminal_finding", inert)
    report = await owner._stage_report([], assets, source, CorrelationGraph())
    return owner, report, published


async def test_report_rewrites_over_the_limit_are_disclosed_in_the_report_and_its_terminal_checkpoint(
    tmp_path, monkeypatch,
):
    owner, report, published = await _report_stage(tmp_path, monkeypatch, grow="finalization")
    assert published == [report]
    assert _issues(report.completeness.issues, FILE_METADATA_ELIDED_CODE) == [
        (FILE_METADATA_ELIDED_CODE, 1, "journal_record_limit"),
    ]
    first, second = report.findings
    assert "call_graph" in first.metadata
    assert "call_graph" not in second.metadata
    assert second.metadata[FILE_METADATA_REF_KEY] == "finding-first"
    stored = await owner._finding_store.get_checkpoint()
    rebuilt = reconstruct_terminal_report(stored.terminal_analysis_snapshot)
    assert rebuilt.completeness == report.completeness
    assert rebuilt.model_dump(exclude={"assets"}) == report.model_dump(exclude={"assets"})


async def test_a_terminal_record_over_the_limit_is_not_stored_and_the_report_is_not_published(
    tmp_path, monkeypatch,
):
    owner, report, published = await _report_stage(tmp_path, monkeypatch, grow="terminal")
    assert published == []
    losses = [issue for issue in report.completeness.issues if issue.code == "checkpoint_persistence_failed"]
    assert [(issue.affected_count, issue.details["reason"], issue.details["error_type"]) for issue in losses] == [
        (1, "size_limit", "SpoolLimitError"),
    ]
    assert REPORT_PERSISTENCE_FAILED_CODE in {issue.code for issue in report.completeness.issues}
    # The report's own findings were never degraded: only the terminal copy did not fit.
    first, second = report.findings
    assert "call_graph" in first.metadata
    assert "call_graph" not in second.metadata
    assert second.metadata[FILE_METADATA_REF_KEY] == "finding-first"
    assert FILE_METADATA_ELIDED_CODE not in {issue.code for issue in report.completeness.issues}
    stored = await owner._finding_store.get_checkpoint()
    assert stored is None or stored.terminal_analysis_snapshot is None
