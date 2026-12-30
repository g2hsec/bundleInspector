"""WP-L TNT-08 (scan pipeline): cross-module DOM flows through the orchestrator.

The worker-pool path, the in-process serial path, the isolated executor and a resumed job must
report the same single flow for the acceptance pair: summaries travel with the worker results,
are kept in the checkpoint, and the flows are linked before the correlation graph is built.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from bundleInspector.config import Config, CrawlerConfig
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.remote_asset_lifetime import (
    RemoteAnalysisRequest,
    analyze_remote_referenced_asset,
)
from bundleInspector.correlator.cross_module_taint import SUMMARY_STATE_KEY
from bundleInspector.storage.models import Finding, JSAsset, JSReference, Report
from tests.fixtures.report_rows import comparable_metadata

_BASE = "https://example.com/assets/"
_ORIGIN = "export const selected = location.hash.slice(1);\n"
_VIEW = (
    'import { selected } from "./origin.js";\n'
    'document.getElementById("panel").innerHTML = selected;\n'
)
_PAIR = {_BASE + "origin.js": _ORIGIN, _BASE + "view.js": _VIEW}


class _NoCollector:
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        pass

    async def __aenter__(self) -> _NoCollector:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def collect(self, url: str, scope: Any) -> Any:
        if False:  # pragma: no cover - keeps this an async generator
            yield None


def _orchestrator(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    job_id: str,
    files: dict[str, str],
    *,
    resume: bool = False,
    serial: bool = False,
    isolated: bool = False,
    categories: list[str] | None = None,
) -> Orchestrator:
    config = Config(
        crawler=CrawlerConfig(use_headless=False, max_depth=0),
        performance=(
            {"execution": "isolated", "workers": 1, "worker_start_timeout_s": 60.0}
            if isolated
            else {}
        ),
    )
    config.cache_dir = tmp_path / "cache"
    config.job_id = job_id
    config.resume = resume
    if categories is not None:
        config.rules.enabled_categories = categories
    config.ensure_dirs()
    orchestrator = Orchestrator(config)
    urls = list(files)

    class _Static(_NoCollector):
        async def collect(self, url: str, scope: Any) -> Any:
            for item in urls:
                yield JSReference(url=item, initiator=url, load_context=url)

    monkeypatch.setattr(
        "bundleInspector.core.orchestrator.is_url_safe",
        lambda url: (True, "OK"),
    )
    monkeypatch.setattr("bundleInspector.core.orchestrator.StaticCollector", _Static)
    monkeypatch.setattr("bundleInspector.core.orchestrator.ManifestCollector", _NoCollector)

    async def _download(ref: JSReference) -> JSAsset:
        content = files[ref.url].encode("utf-8")
        asset = JSAsset(
            url=ref.url,
            content=content,
            size=len(content),
            content_hash="",
            initiator=ref.initiator,
            load_context=ref.load_context,
            load_method=ref.method,
        )
        asset.compute_hash()
        return asset

    monkeypatch.setattr(orchestrator, "_download_js", _download)
    if serial:
        # An instance-level collaborator selects the in-process serial analysis path.
        analyze = orchestrator.rule_engine.analyze
        monkeypatch.setattr(
            orchestrator.rule_engine, "analyze", lambda ir, context: analyze(ir, context)
        )
    return orchestrator


def _flows(report: Report) -> list[Finding]:
    return [finding for finding in report.findings if finding.metadata.get("cross_module") is True]


def _stable(report: Report, finding: Finding) -> dict[str, Any]:
    # `correlation_ids` name the (random) ids of other findings of the same run.
    return {
        **finding.model_dump(mode="json", exclude={"created_at", "correlation_ids", "cluster_id"}),
        "metadata": comparable_metadata(finding, report.findings),
    }


def _cross_module_issues(report: Report) -> list[tuple[str, Any]]:
    return [
        (issue.code, issue.details.get("reason"))
        for issue in report.completeness.issues
        if issue.details.get("component") == "cross_module_taint"
    ]


@pytest.mark.asyncio
async def test_worker_and_serial_paths_link_the_same_single_flow(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    worker_run = _orchestrator(monkeypatch, tmp_path, "worker", _PAIR)
    worker = await worker_run.run(["https://example.com"])
    inverted_run = _orchestrator(
        monkeypatch, tmp_path, "inverted", dict(reversed(list(_PAIR.items())))
    )
    inverted = await inverted_run.run(["https://example.com"])
    serial_run = _orchestrator(monkeypatch, tmp_path, "serial", _PAIR, serial=True)
    serial = await serial_run.run(["https://example.com"])

    # one summary per analyzed file, identical whichever path analyzed it and in whatever order
    summaries = worker_run._cross_module_summaries.to_state()
    assert sorted(summary["file_url"] for summary in summaries) == sorted(_PAIR)
    assert inverted_run._cross_module_summaries.to_state() == summaries
    assert serial_run._cross_module_summaries.to_state() == summaries

    (flow,) = _flows(worker)
    (indicator,) = [finding for finding in worker.findings if finding.value_type == "dom_html_sink"]
    assert flow.evidence == indicator.evidence
    assert flow.evidence.file_url == _BASE + "view.js"
    assert flow.metadata["source_location"]["file_url"] == _BASE + "origin.js"
    assert flow.metadata["source_location"]["line"] == 1
    assert flow.metadata["confirmed"] is True
    assert flow.meaning.execution == "unverified"
    # the annotations of a scan finding: load context of the importing asset
    assert flow.metadata["load_context"] == indicator.metadata["load_context"]
    assert flow.metadata["is_first_party"] is indicator.metadata["is_first_party"]
    for other in (inverted, serial):
        assert [_stable(other, item) for item in _flows(other)] == [_stable(worker, flow)]
        assert len(other.findings) == len(worker.findings)
        assert _cross_module_issues(other) == []
    assert _cross_module_issues(worker) == []


@pytest.mark.asyncio
async def test_isolated_executor_links_the_same_flow_and_resumes_without_duplicates(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """The summaries cross the process boundary of the isolated executor with their findings."""
    worker_run = _orchestrator(monkeypatch, tmp_path, "worker", _PAIR)
    worker = await worker_run.run(["https://example.com"])
    isolated_run = _orchestrator(monkeypatch, tmp_path, "isolated", _PAIR, isolated=True)
    isolated = await isolated_run.run(["https://example.com"])
    resumed_run = _orchestrator(
        monkeypatch, tmp_path, "isolated", _PAIR, isolated=True, resume=True
    )
    resumed = await resumed_run.run(["https://example.com"])

    summaries = worker_run._cross_module_summaries.to_state()
    assert len(summaries) == 2
    assert isolated_run._cross_module_summaries.to_state() == summaries
    assert resumed_run._cross_module_summaries.to_state() == summaries
    (flow,) = _flows(worker)
    for report in (isolated, resumed):
        assert [_stable(report, item) for item in _flows(report)] == [_stable(worker, flow)]
        assert sorted(finding.value_type for finding in report.findings) == [
            "dom_html_sink",
            "taint_flow",
        ]
        assert _cross_module_issues(report) == []


@pytest.mark.asyncio
async def test_resume_links_from_the_checkpointed_summaries_without_duplicates(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    first = _orchestrator(monkeypatch, tmp_path, "resume", _PAIR)
    fresh = await first.run(["https://example.com"])
    assert first._finding_store is not None
    checkpoint = await first._finding_store.get_checkpoint()
    assert checkpoint is not None
    stored = checkpoint.stage_state[SUMMARY_STATE_KEY]
    assert sorted(summary["file_url"] for summary in stored) == sorted(_PAIR)

    resumed_reports = []
    for _attempt in range(2):
        orchestrator = _orchestrator(monkeypatch, tmp_path, "resume", _PAIR, resume=True)

        async def _unexpected(*args: Any, **kwargs: Any) -> Any:  # pragma: no cover - assertion path
            raise AssertionError("analysis must not run again on resume")

        monkeypatch.setattr(orchestrator, "_stage_analyze", _unexpected)
        resumed_reports.append(await orchestrator.run(["https://example.com"]))
        assert len(orchestrator._cross_module_summaries) == 2

    (flow,) = _flows(fresh)
    for report in resumed_reports:
        assert [_stable(report, item) for item in _flows(report)] == [_stable(fresh, flow)]
        assert len(report.findings) == len(fresh.findings)


@pytest.mark.asyncio
async def test_job_interrupted_before_correlation_links_after_resume(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    interrupted = _orchestrator(monkeypatch, tmp_path, "interrupted", _PAIR)

    async def _crash(findings: Any) -> Any:
        raise RuntimeError("stopped before correlation")

    monkeypatch.setattr(interrupted, "_stage_correlate", _crash)
    with pytest.raises(RuntimeError, match="stopped before correlation"):
        await interrupted.run(["https://example.com"])
    assert interrupted._finding_store is not None
    checkpoint = await interrupted._finding_store.get_checkpoint()
    assert checkpoint is not None
    # the analysis checkpoint holds the per-file results and their summaries, no linked flow yet
    assert len(checkpoint.stage_state[SUMMARY_STATE_KEY]) == 2
    assert [finding.value_type for finding in checkpoint.findings] == ["dom_html_sink"]

    resumed = _orchestrator(monkeypatch, tmp_path, "interrupted", _PAIR, resume=True)

    async def _unexpected(*args: Any, **kwargs: Any) -> Any:  # pragma: no cover - assertion path
        raise AssertionError("analysis must not run again on resume")

    monkeypatch.setattr(resumed, "_stage_analyze", _unexpected)
    report = await resumed.run(["https://example.com"])

    (flow,) = _flows(report)
    assert flow.metadata["source_location"]["file_url"] == _BASE + "origin.js"
    assert sorted(finding.value_type for finding in report.findings) == ["dom_html_sink", "taint_flow"]


@pytest.mark.asyncio
async def test_failed_worker_result_yields_no_link_and_no_stale_summary(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    orchestrator = _orchestrator(monkeypatch, tmp_path, "failed", _PAIR, serial=True)
    analyze = orchestrator.rule_engine.analyze

    def _failing(ir: Any, context: Any) -> list[Finding]:
        if context.file_url.endswith("origin.js"):
            raise RuntimeError("worker lost")
        return analyze(ir, context)

    monkeypatch.setattr(orchestrator.rule_engine, "analyze", _failing)

    report = await orchestrator.run(["https://example.com"])

    assert _flows(report) == []
    assert [summary["file_url"] for summary in orchestrator._cross_module_summaries] == [
        _BASE + "view.js"
    ]
    assert any(issue.code == "asset_analysis_failed" for issue in report.completeness.issues)
    assert _cross_module_issues(report) == []


@pytest.mark.asyncio
async def test_negatives_and_disabled_sink_category_in_the_scan_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    same_name_elsewhere = {
        _BASE + "origin.js": 'export const selected = "static";\n',
        _BASE + "other.js": _ORIGIN,
        _BASE + "view.js": _VIEW,
    }
    wrong_path = {_BASE + "lib/origin.js": _ORIGIN, _BASE + "view.js": _VIEW}
    for job_id, files in (("same-name", same_name_elsewhere), ("wrong-path", wrong_path)):
        report = await _orchestrator(monkeypatch, tmp_path, job_id, files, serial=True).run(
            ["https://example.com"]
        )
        assert _flows(report) == []
        assert _cross_module_issues(report) == []

    disabled = _orchestrator(
        monkeypatch, tmp_path, "no-sink", _PAIR, serial=True, categories=["endpoint", "secret"]
    )
    report = await disabled.run(["https://example.com"])
    assert report.findings == [] or all(
        finding.category.value != "sink" for finding in report.findings
    )
    assert len(disabled._cross_module_summaries) == 0
    assert disabled._finding_store is not None
    checkpoint = await disabled._finding_store.get_checkpoint()
    assert checkpoint is not None and SUMMARY_STATE_KEY not in checkpoint.stage_state


@pytest.mark.asyncio
async def test_re_export_disclosure_reaches_the_report(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    files = {
        _BASE + "origin.js": _ORIGIN,
        _BASE + "index.js": 'export * from "./origin.js";\n',
        _BASE + "view.js": _VIEW.replace("./origin.js", "./index.js"),
    }

    report = await _orchestrator(monkeypatch, tmp_path, "barrel", files, serial=True).run(
        ["https://example.com"]
    )

    assert _flows(report) == []
    assert _cross_module_issues(report) == [("rule_analysis_incomplete", "re_export_not_followed")]


def test_isolated_worker_task_returns_the_summary_with_its_findings() -> None:
    config = Config()
    asset = JSAsset(url=_BASE + "view.js", content=_VIEW.encode("utf-8"), content_hash="")
    asset.compute_hash()

    result = analyze_remote_referenced_asset(
        RemoteAnalysisRequest((0, asset, None, None, config), None)
    )

    assert isinstance(result, tuple) and len(result) == 9
    summary = getattr(result[5], "cross_module_summary", None)
    assert isinstance(summary, dict)
    assert [sink["sink"] for sink in summary["import_sinks"]] == ["innerhtml="]
    assert (summary["file_url"], summary["file_hash"]) == (asset.url, asset.content_hash)
