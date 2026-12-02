"""FIX-R4T3 item 2 end to end (remote scan, legacy pool and isolated execution): an analysis journal
quota never ends the scan. The report leaves out what the journal could not store and counts every
such finding exactly (`report_findings_dropped`, `details.reason`), also across an interrupted scan
and its resume. Collection is synthetic: the crawl returns fixed references and downloads are served
by `httpx.MockTransport` (no network). On the pre-change tree each case ends in
`AnalysisFindingLimitError` without a report (`wp/FIX-R4T3_quota_before.json`)."""

from __future__ import annotations

import asyncio

import httpx
import pytest

import bundleInspector.core.orchestrator as orchestration
from bundleInspector.config import Config
from bundleInspector.core.completeness_semantics import coverage_class
from bundleInspector.core.report_budget import FINDINGS_DROPPED_CODE
from bundleInspector.storage import analysis_finding_journal as journal_module
from bundleInspector.storage.models import JSReference

ORIGIN = "https://example.test"
_FILES = 12
_QUOTAS = {
    "bytes": ("MAX_JOURNAL_BYTES", 96 * 1024, journal_module.QUOTA_BYTES),
    "entries": ("MAX_DIRECTORY_ENTRIES", 8, journal_module.QUOTA_ENTRIES),
    "blocks": ("ANALYSIS_FINDING_JOURNAL_MAX_BLOCKS", 4, journal_module.QUOTA_BLOCKS),
}


def _script(index: int) -> str:
    lines = [f"// fixture {index}"]
    for item in range(6):
        lines.append(f'fetch("/api/fixture/{index}/item{item}", {{method: "POST"}});')
        lines.append(f'const endpoint{item} = "https://api.example.test/v{index}/resource{item}";')
    return "\n".join(lines) + "\n"


@pytest.fixture(autouse=True)
def synthetic_target(monkeypatch):
    scripts = {f"/bundle{index:03d}.js": _script(index).encode() for index in range(_FILES)}

    def handler(request: httpx.Request) -> httpx.Response:
        body = scripts.get(request.url.path)
        if body is None:
            return httpx.Response(404, request=request)
        return httpx.Response(200, headers={"content-type": "application/javascript"}, content=body, request=request)

    monkeypatch.setattr(orchestration, "build_pinned_transport", lambda **_kwargs: httpx.MockTransport(handler))
    monkeypatch.setattr(orchestration, "is_url_safe", lambda *_args, **_kwargs: (True, "OK"))


def _owner(tmp_path, name, execution, *, resume=False):
    owner = orchestration.Orchestrator(Config(
        cache_dir=tmp_path / name / "cache", temp_dir=tmp_path / name / "temp", job_id=name, resume=resume,
        scope={"allowed_domains": ["example.test"], "third_party_policy": "skip"},
        crawler={"use_headless": False, "rate_limit": 0, "max_retries": 0, "max_depth": 0},
        performance={"execution": execution, "workers": 1, "worker_start_timeout_s": 30.0},
    ))

    async def crawl(*_args, **_kwargs):
        return [JSReference(url=f"{ORIGIN}/bundle{index:03d}.js") for index in range(_FILES)]

    owner._stage_crawl = crawl
    return owner


def _dropped(report):
    return [issue for issue in report.completeness.issues if issue.code == FINDINGS_DROPPED_CODE]


@pytest.mark.parametrize("execution", ["legacy", "isolated"])
@pytest.mark.parametrize("quota", sorted(_QUOTAS))
async def test_a_journal_quota_leaves_findings_out_and_the_scan_report_counts_each(
    tmp_path, monkeypatch, execution, quota,
):
    baseline = list((await _owner(tmp_path, "baseline", execution).run([ORIGIN + "/"])).findings)
    name, limit, reason = _QUOTAS[quota]
    monkeypatch.setattr(journal_module, name, limit)

    report = await _owner(tmp_path, "quota", execution).run([ORIGIN + "/"])

    findings = list(report.findings)
    dropped = _dropped(report)
    assert dropped and {issue.details["reason"] for issue in dropped} == {reason}
    assert all(coverage_class(issue) == "coverage_loss" for issue in dropped)
    assert len(findings) + sum(issue.affected_count for issue in dropped) == len(baseline)
    assert 0 < len(findings) < len(baseline)
    remaining = sorted(finding.extracted_value for finding in baseline)
    for finding in findings:
        remaining.remove(finding.extracted_value)
    assert report.completeness.status == "partial"


async def test_scan_drops_before_an_interruption_are_counted_once_after_the_resume(tmp_path, monkeypatch):
    baseline = list((await _owner(tmp_path, "baseline", "isolated").run([ORIGIN + "/"])).findings)
    monkeypatch.setattr(journal_module, "MAX_JOURNAL_BYTES", 96 * 1024)
    owner = _owner(tmp_path, "resumed", "isolated")
    native_store = owner._store_checkpoint
    stored = []

    async def interrupt_after_the_analysis_checkpoint(stage, *args, **kwargs):
        result = await native_store(stage, *args, **kwargs)
        stored.append(stage)
        if stage == orchestration.PipelineStage.ANALYZE:
            # The analysis checkpoint is durable and holds the analysis stage's quota drops; the
            # scan stops before correlation, whose copies the resumed scan writes again.
            raise asyncio.CancelledError("after the durable analysis checkpoint")
        return result

    owner._store_checkpoint = interrupt_after_the_analysis_checkpoint
    with pytest.raises(asyncio.CancelledError):
        await owner.run([ORIGIN + "/"])

    report = await _owner(tmp_path, "resumed", "isolated", resume=True).run([ORIGIN + "/"])

    findings = list(report.findings)
    dropped = _dropped(report)
    assert {issue.details["reason"] for issue in dropped} == {journal_module.QUOTA_BYTES}
    assert len(findings) + sum(issue.affected_count for issue in dropped) == len(baseline)
    assert 0 < len(findings) < len(baseline)
