"""WP-I I-02: merged completeness issues combine ``coverage_preserved`` identically on every path.

A detector event that keeps every affected site surfaced carries ``coverage_preserved: True``
(00_WORKPLAN 2.2). When the same issue is observed for several assets the occurrences are merged;
the merged issue preserves coverage only if every occurrence did (``cli._add_issue``). The remote
orchestrator used to keep the first occurrence's details, so a merged remote issue could claim
preserved coverage for an occurrence that lost sites. Local legacy, local isolated, remote serial
and remote parallel analysis must produce the same completeness for the same inputs.

Workers normally run in child processes; here the slot runners execute the real worker tasks
in-process (in a thread, as a worker would) so one deterministic probe event reaches every path.
"""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from typing import Any

import pytest

import bundleInspector.cli as cli_module
import bundleInspector.core.local_asset_execution as local_execution
import bundleInspector.core.orchestrator as orchestrator_module
from bundleInspector.config import Config, CrawlerConfig, ParserConfig
from bundleInspector.core.asset_executor import SlotOutcome
from bundleInspector.core.completeness_semantics import ANALYSIS_NOTE, COVERAGE_LOSS, coverage_class
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import CompletenessIssue, JSAsset, Report

_PROBE_REASON = "wpi_parity_probe"
_PRESERVED = "WPI_PRESERVED"
_LOST = "WPI_LOST"


def _probe_event(preserved: bool) -> dict[str, Any]:
    event: dict[str, Any] = {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": _PROBE_REASON,
        "partial_results": True,
        "limit": 0,
    }
    if preserved:
        event["coverage_preserved"] = True
    return event


@pytest.fixture
def probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every analyzed source naming a marker records one probe event, like a detector would."""
    original = RuleEngine.analyze

    def analyze(self: RuleEngine, ir: Any, context: Any) -> Any:
        findings = original(self, ir, context)
        source = context.source_content or ""
        if _PRESERVED in source or _LOST in source:
            events = context.metadata.setdefault("analysis_incomplete", [])
            events.append(_probe_event(_PRESERVED in source))
        return findings

    monkeypatch.setattr(RuleEngine, "analyze", analyze)


def _sources(markers: tuple[str, ...]) -> list[str]:
    return [
        f'const marker = "{marker}";\nfetch("/api/parity-{index}");\n'
        for index, marker in enumerate(markers)
    ]


def _probe_issues(report: Report) -> list[dict[str, Any]]:
    return [
        issue.model_dump(mode="json")
        for issue in report.completeness.issues
        if isinstance(issue.details, dict) and issue.details.get("reason") == _PROBE_REASON
    ]


async def _in_process_slots(task: Any, payloads: Any, **kwargs: Any) -> list[Any]:
    kwargs["initializer"](*kwargs["initargs"])
    for payload in payloads:
        outcome = SlotOutcome(payload[0], value=await asyncio.to_thread(task, payload))
        await kwargs["on_result"](outcome)
    return []


async def _in_process_batches(task: Any, payloads: list[Any], **kwargs: Any) -> list[Any]:
    kwargs["initializer"](*kwargs["initargs"])
    return [await asyncio.to_thread(task, payload) for payload in payloads]


async def _local(tmp_path: Path, markers: tuple[str, ...], execution: str) -> Report:
    root = tmp_path / f"local-{execution}"
    root.mkdir()
    paths = []
    for index, source in enumerate(_sources(markers)):
        path = root / f"{index:02d}_asset.js"
        path.write_text(source, encoding="utf-8")
        paths.append(str(path))
    config = Config(
        cache_dir=root / "cache",
        job_id=f"wpi-parity-{execution}",
        performance={"execution": execution, "workers": 1, "worker_start_timeout_s": 30.0},
    )
    report = await cli_module._run_local_analysis(
        paths, recursive=False, include_json=False, verbose=False, quiet=True, config=config,
    )
    assert isinstance(report, Report)
    return report


async def _noop(*_args: Any, **_kwargs: Any) -> None:
    return None


async def _persist_ok(*_args: Any, **_kwargs: Any) -> bool:
    return True


async def _remote(
    tmp_path: Path, markers: tuple[str, ...], monkeypatch: pytest.MonkeyPatch, *, parallel: bool,
) -> Report:
    config = Config(
        cache_dir=tmp_path / f"remote-{parallel}",
        job_id=f"wpi-parity-remote-{str(parallel).lower()}",
        crawler=CrawlerConfig(use_headless=False),
        parser=ParserConfig(beautify=False, resolve_sourcemaps=False),
    )
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.test"]
    monkeypatch.setattr(orchestrator, "_persist_ast", _noop)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _noop)
    monkeypatch.setattr(orchestrator, "_persist_report", _persist_ok)
    if parallel:
        monkeypatch.setenv("BUNDLEINSPECTOR_PARALLEL", "2")
    else:
        monkeypatch.delenv("BUNDLEINSPECTOR_PARALLEL", raising=False)
    assets = []
    for index, source in enumerate(_sources(markers)):
        content = source.encode()
        assets.append(JSAsset(
            url=f"https://example.test/{index:02d}_asset.js",
            content=content,
            content_hash=hashlib.sha256(content).hexdigest(),
            is_first_party=True,
        ))
    if not parallel:
        await orchestrator._stage_parse(assets)
    findings = await orchestrator._stage_analyze(assets)
    return await orchestrator._stage_report(
        orchestrator._seed_urls, assets, findings, CorrelationGraph(),
    )


@pytest.mark.parametrize(
    "markers,expected_class,expected_flag",
    [
        ((_PRESERVED, _LOST), COVERAGE_LOSS, False),
        ((_LOST, _PRESERVED), COVERAGE_LOSS, None),
        ((_PRESERVED, _PRESERVED), ANALYSIS_NOTE, True),
        ((_LOST, _LOST), COVERAGE_LOSS, None),
    ],
)
async def test_every_path_merges_the_coverage_flag_identically(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    probe: None,
    markers: tuple[str, ...],
    expected_class: str,
    expected_flag: bool | None,
) -> None:
    monkeypatch.setattr(local_execution, "run_configured_asset_slots", _in_process_slots)
    monkeypatch.setattr(orchestrator_module, "_run_bounded_process_batches", _in_process_batches)

    reports = {
        "local-legacy": await _local(tmp_path, markers, "legacy"),
        "local-isolated": await _local(tmp_path, markers, "isolated"),
        "remote-serial": await _remote(tmp_path, markers, monkeypatch, parallel=False),
        "remote-parallel": await _remote(tmp_path, markers, monkeypatch, parallel=True),
    }

    projections = {path: _probe_issues(report) for path, report in reports.items()}
    reference = projections["local-legacy"]
    assert len(reference) == 1
    issue = reference[0]
    assert issue["code"] == "rule_analysis_incomplete"
    assert issue["affected_count"] == 2
    assert issue["details"].get("coverage_preserved") is expected_flag
    assert coverage_class(issue) == expected_class
    for path, projection in projections.items():
        assert projection == reference, path


def test_orchestrator_merge_is_and_and_never_upgrades() -> None:
    def merged(first: dict[str, Any], second: dict[str, Any]) -> CompletenessIssue:
        orchestrator = Orchestrator(Config(crawler=CrawlerConfig(use_headless=False)))
        for details in (first, second):
            orchestrator._add_completeness_issue(
                code="rule_analysis_incomplete",
                stage="analyze",
                message="Rule analysis was incomplete (endpoint_detector: wpi_parity_probe)",
                affected_count=1,
                details=dict(details),
            )
        [issue] = orchestrator._completeness_issues
        return issue

    preserved, lost = _probe_event(True), _probe_event(False)

    assert merged(preserved, preserved).details["coverage_preserved"] is True
    assert merged(preserved, lost).details["coverage_preserved"] is False
    # A later preserved occurrence never upgrades an issue that already lost coverage.
    assert "coverage_preserved" not in merged(lost, preserved).details
    assert merged(preserved, {**preserved, "coverage_preserved": "true"}).details[
        "coverage_preserved"
    ] is False
    assert merged(preserved, lost).affected_count == 2
