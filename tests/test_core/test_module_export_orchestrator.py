"""F02-5 (scan pipeline): module-export references linked across chunks in the orchestrator.

The worker-pool path, the in-process serial path and a resumed job report the same resolved
endpoint for the split chunk pair: summaries travel with the per-asset results, are kept in the
checkpoint, and are linked at the start of correlation.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from bundleInspector.config import Config, CrawlerConfig
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.correlator import module_export_linker
from bundleInspector.correlator.module_export_linker import (
    BUDGET_REASON,
    COMPONENT,
    CONFLICT_REASON,
    MODULE_EXPORT_STATE_KEY,
)
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.rules.module_exports import RESOLUTION_METADATA_KEY
from bundleInspector.storage.models import Finding, JSAsset, JSReference, Report

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "request_reconstruction"
_BASE = "https://example.com/static/js/"
_RESOLVED = "https://api.example.com/v1/lan001A05"


def _split() -> dict[str, str]:
    return {
        _BASE + path.name: path.read_text(encoding="utf-8")
        for path in sorted((FIXTURES / "user_snippet_a_split").glob("*.js"))
    }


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
    config.ensure_dirs()
    orchestrator = Orchestrator(config)
    urls = list(files)

    class _Static(_NoCollector):
        async def collect(self, url: str, scope: Any) -> Any:
            for item in urls:
                yield JSReference(url=item, initiator=url, load_context=url)

    monkeypatch.setattr("bundleInspector.core.orchestrator.is_url_safe", lambda url: (True, "OK"))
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
        monkeypatch.setattr(orchestrator.rule_engine, "analyze", lambda ir, context: analyze(ir, context))
    return orchestrator


def _endpoints(report: Report) -> list[Finding]:
    return [finding for finding in report.findings if finding.value_type == "api_endpoint"]


def _stable(finding: Finding) -> dict[str, Any]:
    return finding.model_dump(
        mode="json", exclude={"id", "created_at", "correlation_ids", "cluster_id"},
    )


def _without_finding_ids(state: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Summaries of one run name that run's (random) finding ids."""
    return [
        {
            **summary,
            "unresolved": [
                {key: value for key, value in item.items() if key != "finding_ids"}
                for item in summary.get("unresolved", [])
            ],
            "rewrites": [
                {key: value for key, value in item.items() if key != "finding_id"}
                for item in summary.get("rewrites", [])
            ],
        }
        for summary in state
    ]


def _linker_issues(report: Report) -> list[tuple[str, Any, Any]]:
    return [
        (issue.code, issue.details.get("reason"), issue.details.get("affected_count"))
        for issue in report.completeness.issues
        if issue.details.get("component") == COMPONENT
    ]


@pytest.mark.asyncio
async def test_worker_and_serial_paths_resolve_the_split_pair_in_any_order(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    files = _split()
    worker_run = _orchestrator(monkeypatch, tmp_path, "worker", files)
    worker = await worker_run.run(["https://example.com"])
    inverted_run = _orchestrator(monkeypatch, tmp_path, "inverted", dict(reversed(list(files.items()))))
    inverted = await inverted_run.run(["https://example.com"])
    serial_run = _orchestrator(monkeypatch, tmp_path, "serial", files, serial=True)
    serial = await serial_run.run(["https://example.com"])

    summaries = _without_finding_ids(worker_run._module_export_summaries.to_state())
    assert sorted(summary["file_url"] for summary in summaries) == sorted(files)
    assert _without_finding_ids(inverted_run._module_export_summaries.to_state()) == summaries
    assert _without_finding_ids(serial_run._module_export_summaries.to_state()) == summaries

    (endpoint,) = _endpoints(worker)
    assert endpoint.extracted_value == _RESOLVED
    assert endpoint.evidence.file_url == _BASE + "412.chunk.js"
    assert endpoint.metadata["request_contract"]["headers"]["Group-Seq"] == "group-7"
    references = endpoint.metadata[RESOLUTION_METADATA_KEY]["references"]
    assert {item["location"]["asset_url"] for item in references} == {_BASE + "179.chunk.js"}
    for other in (inverted, serial):
        assert [_stable(item) for item in _endpoints(other)] == [_stable(endpoint)]
    for report in (worker, inverted, serial):
        assert _linker_issues(report) == []


@pytest.mark.asyncio
async def test_isolated_executor_carries_the_summaries_and_resumes_without_relinking(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """The summaries cross the process boundary of the isolated executor with their findings."""
    files = _split()
    isolated_run = _orchestrator(monkeypatch, tmp_path, "isolated", files, isolated=True)
    isolated = await isolated_run.run(["https://example.com"])
    resumed_run = _orchestrator(monkeypatch, tmp_path, "isolated", files, isolated=True, resume=True)
    resumed = await resumed_run.run(["https://example.com"])

    assert len(isolated_run._module_export_summaries) == 2
    assert resumed_run._module_export_summaries.to_state() == isolated_run._module_export_summaries.to_state()
    (endpoint,) = _endpoints(isolated)
    assert endpoint.extracted_value == _RESOLVED
    assert [_stable(item) for item in _endpoints(resumed)] == [_stable(endpoint)]
    assert _linker_issues(isolated) == _linker_issues(resumed) == []


@pytest.mark.asyncio
async def test_resume_restores_the_summaries_and_links_once(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    files = _split()
    interrupted = _orchestrator(monkeypatch, tmp_path, "resume", files)

    async def _crash(findings: Any) -> Any:
        raise RuntimeError("stopped before correlation")

    monkeypatch.setattr(interrupted, "_stage_correlate", _crash)
    with pytest.raises(RuntimeError, match="stopped before correlation"):
        await interrupted.run(["https://example.com"])
    assert interrupted._finding_store is not None
    checkpoint = await interrupted._finding_store.get_checkpoint()
    assert checkpoint is not None
    stored = checkpoint.stage_state[MODULE_EXPORT_STATE_KEY]
    assert sorted(summary["file_url"] for summary in stored) == sorted(files)
    # the checkpointed findings are the per-file results: nothing linked yet
    assert [finding.extracted_value for finding in checkpoint.findings if finding.value_type == "api_endpoint"] == [
        "${...}/lan001A05"
    ]

    reports = []
    for _attempt in range(2):
        resumed = _orchestrator(monkeypatch, tmp_path, "resume", files, resume=True)

        async def _unexpected(*args: Any, **kwargs: Any) -> Any:  # pragma: no cover - assertion path
            raise AssertionError("analysis must not run again on resume")

        monkeypatch.setattr(resumed, "_stage_analyze", _unexpected)
        reports.append(await resumed.run(["https://example.com"]))
        assert resumed._module_export_summaries.to_state() == stored

    first, second = reports
    (endpoint,) = _endpoints(first)
    assert endpoint.extracted_value == _RESOLVED
    assert [_stable(item) for item in _endpoints(second)] == [_stable(endpoint)]
    assert len(second.findings) == len(first.findings)


@pytest.mark.asyncio
async def test_conflict_and_budget_are_disclosed_in_the_report(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    files = _split()
    conflicting = dict(files)
    conflicting[_BASE + "180.chunk.js"] = files[_BASE + "179.chunk.js"].replace(
        "https://api.example.com/v1", "https://staging.example.com/v1"
    ).replace("[[179]", "[[180]")

    report = await _orchestrator(monkeypatch, tmp_path, "conflict", conflicting, serial=True).run(
        ["https://example.com"]
    )

    assert [finding.extracted_value for finding in _endpoints(report)] == ["${...}/lan001A05"]
    assert _linker_issues(report) == [("rule_analysis_incomplete", CONFLICT_REASON, 2)]
    (issue,) = [item for item in report.completeness.issues if item.details.get("component") == COMPONENT]
    public = PublicReportProjector._public_issue_payload(issue)
    assert public["details"]["component"] == COMPONENT
    assert public["details"]["reason"] == CONFLICT_REASON

    monkeypatch.setattr(module_export_linker, "MAX_FAMILY_REFERENCES", 1)
    report = await _orchestrator(monkeypatch, tmp_path, "budget", files, serial=True).run(
        ["https://example.com"]
    )

    assert [finding.extracted_value for finding in _endpoints(report)] == ["${...}/lan001A05"]
    assert _linker_issues(report) == [("rule_analysis_incomplete", BUDGET_REASON, 2)]


@pytest.mark.asyncio
async def test_endpoint_category_off_keeps_no_summaries(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    orchestrator = _orchestrator(monkeypatch, tmp_path, "no-endpoint", _split())
    orchestrator.config.rules.enabled_categories = ["secret"]

    await orchestrator.run(["https://example.com"])

    assert len(orchestrator._module_export_summaries) == 0
    assert orchestrator._finding_store is not None
    checkpoint = await orchestrator._finding_store.get_checkpoint()
    assert checkpoint is not None and MODULE_EXPORT_STATE_KEY not in checkpoint.stage_state
