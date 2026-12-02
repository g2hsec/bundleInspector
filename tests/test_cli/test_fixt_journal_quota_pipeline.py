"""FIX-R4T3 item 2 end to end (local analyze, legacy in-process and isolated execution): an analysis
journal quota never ends the run. The report leaves out what the journal could not store and counts
every such finding exactly (`report_findings_dropped`, coverage loss, `details.reason`), also across
an interrupted run and its resume. On the pre-change tree each case ends in `AnalysisFindingLimitError`
without a report (`wp/FIX-R4T3_quota_before.json`)."""

from __future__ import annotations

import asyncio
from contextlib import contextmanager

import httpx
import pytest

import bundleInspector.cli as cli
from bundleInspector.config import Config
from bundleInspector.core.completeness_semantics import coverage_class
from bundleInspector.core.report_budget import FINDINGS_DROPPED_CODE
from bundleInspector.storage import analysis_finding_journal as journal_module

_FILES = 12
_QUOTAS = {
    "bytes": ("MAX_JOURNAL_BYTES", 96 * 1024, journal_module.QUOTA_BYTES),
    "entries": ("MAX_DIRECTORY_ENTRIES", 8, journal_module.QUOTA_ENTRIES),
    "blocks": ("ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS", 4, journal_module.QUOTA_BLOCKS),
}


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def forbidden(*_args, **_kwargs):
        pytest.fail("journal quota fixtures must not use the network")

    monkeypatch.setattr(httpx.AsyncClient, "send", forbidden)
    monkeypatch.setattr(httpx.Client, "send", forbidden)


def _paths(tmp_path):
    directory = tmp_path / "site"
    directory.mkdir()
    paths = []
    for index in range(_FILES):
        lines = [f"// fixture {index}"]
        for item in range(6):
            lines.append(f'fetch("/api/fixture/{index}/item{item}", {{method: "POST"}});')
            lines.append(f'const endpoint{item} = "https://api.example.test/v{index}/resource{item}";')
        path = directory / f"bundle{index:03d}.js"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        paths.append(path)
    return paths


def _config(tmp_path, name, execution):
    return Config(
        cache_dir=tmp_path / name / "cache", temp_dir=tmp_path / name / "temp", job_id=name,
        performance={"execution": execution, "workers": 1, "worker_start_timeout_s": 30.0},
    )


async def _run(paths, config):
    return await cli._run_local_analysis(
        [str(path) for path in paths], recursive=False, include_json=False, verbose=False, quiet=True,
        config=config,
    )


def _dropped(report):
    return [issue for issue in report.completeness.issues if issue.code == FINDINGS_DROPPED_CODE]


def _values(findings):
    return sorted(finding.extracted_value for finding in findings)


@pytest.mark.parametrize("execution", ["legacy", "isolated"])
@pytest.mark.parametrize("quota", sorted(_QUOTAS))
async def test_a_journal_quota_leaves_findings_out_and_the_report_counts_each(
    tmp_path, monkeypatch, execution, quota,
):
    paths = _paths(tmp_path)
    baseline = list((await _run(paths, _config(tmp_path, "baseline", execution))).findings)
    name, limit, reason = _QUOTAS[quota]
    monkeypatch.setattr(journal_module, name, limit)

    report = await _run(paths, _config(tmp_path, "quota", execution))

    findings = list(report.findings)
    dropped = _dropped(report)
    assert dropped and {issue.details["reason"] for issue in dropped} == {reason}
    assert all(coverage_class(issue) == "coverage_loss" for issue in dropped)
    # Exact: every finding of the baseline is either in the report or counted as left out.
    assert len(findings) + sum(issue.affected_count for issue in dropped) == len(baseline)
    assert 0 < len(findings) < len(baseline)
    remaining = _values(baseline)
    for value in _values(findings):
        remaining.remove(value)
    assert report.completeness.status == "partial"
    assert report.summary.total_findings == len(findings)


async def test_drops_before_an_interruption_are_counted_once_after_the_resume(tmp_path, monkeypatch):
    paths = _paths(tmp_path)
    baseline = list((await _run(paths, _config(tmp_path, "baseline", "isolated"))).findings)
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", 96 * 1024)
    config = _config(tmp_path, "resumed", "isolated")
    observe = cli.observe_local_checkpoint
    committed = []

    @contextmanager
    def interrupt_after_four_checkpoints(generation):
        with observe(generation):
            yield
        committed.append(generation)
        if len(committed) == 4:
            raise asyncio.CancelledError("after a durable checkpoint that holds journal quota drops")

    monkeypatch.setattr(cli, "observe_local_checkpoint", interrupt_after_four_checkpoints)
    with pytest.raises(asyncio.CancelledError):
        await _run(paths, config)
    monkeypatch.setattr(cli, "observe_local_checkpoint", observe)
    config.resume = True

    report = await _run(paths, config)

    findings = list(report.findings)
    dropped = _dropped(report)
    assert {issue.details["reason"] for issue in dropped} == {journal_module.QUOTA_BYTES}
    assert len(findings) + sum(issue.affected_count for issue in dropped) == len(baseline)
    assert 0 < len(findings) < len(baseline)
