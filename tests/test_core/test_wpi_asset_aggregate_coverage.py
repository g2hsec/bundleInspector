"""WP-I I-03: the per-asset ``asset_analysis_incomplete`` aggregate and its coverage meaning.

The aggregate stands for the diagnostics a producer appended to an asset while analyzing it (the
summaries of virtual-source / enrichment events, IR errors and, on the remote path, parser errors).
It is an analysis note -- ``details.coverage_preserved: True`` -- only when every one of them is the
summary of an event that is itself an analysis note. All four producers (local legacy, local
isolated, remote serial, remote parallel) use ``asset_aggregate_issue_details`` and must produce
identical completeness for the same inputs.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

import bundleInspector.cli as cli_module
import bundleInspector.core.local_asset_execution as local_execution
import bundleInspector.core.orchestrator as orchestrator_module
from bundleInspector.config import Config, CrawlerConfig, ParserConfig
from bundleInspector.core import asset_analyzer as asset_analyzer_module
from bundleInspector.core.asset_analyzer import (
    _asset_enrichment_event,
    _ir_incomplete_event,
    _virtual_event_summary,
)
from bundleInspector.core.asset_executor import SlotOutcome
from bundleInspector.core.completeness_semantics import coverage_signal
from bundleInspector.core.local_asset_execution import asset_aggregate_issue_details
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.storage.models import JSAsset, Report

_CAP_EVENT = {
    "component": "virtual_source_provenance",
    "reason": "occurrence_cap",
    "partial_results": True,
    "source_hash": "a" * 64,
    "occurrence_count": 3,
    "occurrence_cap": 2,
}
_PARSER_EVENT = {
    "component": "virtual_source_parser",
    "reason": "parse_failed",
    "partial_results": True,
    "source_hash": "b" * 64,
}


def _summary(event: dict[str, Any]) -> str:
    summary = _virtual_event_summary(event)
    assert summary is not None
    return summary


# ------------------------------------------------------------------------------ the decision


@pytest.mark.parametrize(
    "event",
    [
        _asset_enrichment_event(),
        _CAP_EVENT,
        {"component": "virtual_source_enrichment", "reason": "failed", "partial_results": True},
        {**_PARSER_EVENT, "coverage_preserved": True},
    ],
    ids=["asset-enrichment", "occurrence-cap", "virtual-enrichment", "flagged-virtual-event"],
)
def test_note_only_contributions_preserve_coverage(event: dict[str, Any]) -> None:
    assert asset_aggregate_issue_details([_summary(event)], [event]) == {"coverage_preserved": True}


@pytest.mark.parametrize(
    "contributions,events",
    [
        ([], [_CAP_EVENT]),  # nothing contributed
        ([_summary(_PARSER_EVENT)], [_PARSER_EVENT]),  # virtual parse failure: loss
        ([_summary(_CAP_EVENT), _summary(_PARSER_EVENT)], [_CAP_EVENT, _PARSER_EVENT]),
        ([_summary(_CAP_EVENT), "Intermediate representation truncated"], [_CAP_EVENT]),
        (["Tree-sitter recovery ERROR node retained"], [_CAP_EVENT]),  # parser diagnostic
        ([_summary(_CAP_EVENT)], []),  # unexplained diagnostic
        ([_summary(_CAP_EVENT)], ["not-an-event", None]),
    ],
    ids=["empty", "loss-event", "mixed", "ir-error", "parser-error", "no-event", "malformed"],
)
def test_any_loss_or_unexplained_contribution_keeps_coverage_loss(
    contributions: list[str], events: list[Any],
) -> None:
    assert asset_aggregate_issue_details(contributions, events) == {}


def test_a_summary_shared_with_a_loss_event_is_loss() -> None:
    note = {**_PARSER_EVENT, "coverage_preserved": True}
    assert _summary(note) == _summary(_PARSER_EVENT)

    assert asset_aggregate_issue_details([_summary(note)], [note, _PARSER_EVENT]) == {}
    assert asset_aggregate_issue_details([_summary(note)], [_ir_incomplete_event(), note]) == {
        "coverage_preserved": True,
    }


# ------------------------------------------------------------------------------ path parity


async def _in_process_slots(task: Any, payloads: Any, **kwargs: Any) -> list[Any]:
    kwargs["initializer"](*kwargs["initargs"])
    for payload in payloads:
        outcome = SlotOutcome(payload[0], value=await asyncio.to_thread(task, payload))
        await kwargs["on_result"](outcome)
    return []


async def _in_process_batches(task: Any, payloads: list[Any], **kwargs: Any) -> list[Any]:
    kwargs["initializer"](*kwargs["initargs"])
    return [await asyncio.to_thread(task, payload) for payload in payloads]


_BUNDLE = 'fetch("/api/aggregate-bundle");\n//# sourceMappingURL=bundle.js.map\n'
_MAP_SOURCES = [
    ("src/a.js", 'fetch("/api/aggregate-capped");'),
    ("src/b.js", 'fetch("/api/aggregate-capped");'),
]


async def _local(tmp_path: Path, execution: str, sources: list[tuple[str, str]]) -> Report:
    root = tmp_path / f"local-{execution}"
    root.mkdir()
    (root / "bundle.js").write_text(_BUNDLE, encoding="utf-8")
    (root / "bundle.js.map").write_text(json.dumps({
        "version": 3,
        "file": "bundle.js",
        "sources": [path for path, _ in sources],
        "sourcesContent": [content for _, content in sources],
        "names": [],
        "mappings": "AAAA",
    }), encoding="utf-8")
    config = Config(
        cache_dir=root / "cache",
        job_id=f"wpi-aggregate-{execution}",
        performance={"execution": execution, "workers": 1, "worker_start_timeout_s": 30.0},
    )
    report = await cli_module._run_local_analysis(
        [str(root / "bundle.js")], recursive=False, include_json=False, verbose=False,
        quiet=True, config=config,
    )
    assert isinstance(report, Report)
    return report


async def _noop(*_args: Any, **_kwargs: Any) -> None:
    return None


async def _persist_ok(*_args: Any, **_kwargs: Any) -> bool:
    return True


async def _remote(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sources: list[tuple[str, str]], *,
    parallel: bool,
) -> Report:
    config = Config(
        cache_dir=tmp_path / f"remote-{parallel}",
        job_id=f"wpi-aggregate-remote-{str(parallel).lower()}",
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
    content = _BUNDLE.encode()
    asset = JSAsset(
        url="https://example.test/bundle.js",
        content=content,
        content_hash=hashlib.sha256(content).hexdigest(),
        is_first_party=True,
    )
    if not parallel:
        await orchestrator._stage_parse([asset])
    orchestrator._sourcemaps[asset.content_hash] = SourceMapInfo(
        url=None,
        content=None,
        is_inline=True,
        sources=[path for path, _ in sources],
        sources_content=[content for _, content in sources],
        mappings="",
    )
    findings = await orchestrator._stage_analyze([asset])
    return await orchestrator._stage_report(
        orchestrator._seed_urls, [asset], findings, CorrelationGraph(),
    )


def _aggregate(report: Report) -> list[dict[str, Any]]:
    return [
        issue.model_dump(mode="json")
        for issue in report.completeness.issues
        if issue.code == "asset_analysis_incomplete"
    ]


@pytest.mark.parametrize(
    "sources,expected_details,expected_state",
    [
        (_MAP_SOURCES, {"coverage_preserved": True}, "complete"),
        (
            [*_MAP_SOURCES, ("src/broken.tsx", "const view = <div dangerouslySetInnerHTML={{")],
            {},
            "loss",
        ),
    ],
    ids=["occurrence-cap-note", "virtual-parse-loss"],
)
async def test_every_path_reports_the_same_aggregate_meaning(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    sources: list[tuple[str, str]],
    expected_details: dict[str, Any],
    expected_state: str,
) -> None:
    # One displayed occurrence per finding: the two identical map sources exceed it (a note).
    monkeypatch.setattr(asset_analyzer_module, "_MAX_SOURCE_OCCURRENCES", 1)
    monkeypatch.setattr(local_execution, "run_configured_asset_slots", _in_process_slots)
    monkeypatch.setattr(orchestrator_module, "_run_bounded_process_batches", _in_process_batches)

    reports = {
        "local-legacy": await _local(tmp_path, "legacy", sources),
        "local-isolated": await _local(tmp_path, "isolated", sources),
        "remote-serial": await _remote(tmp_path, monkeypatch, sources, parallel=False),
        "remote-parallel": await _remote(tmp_path, monkeypatch, sources, parallel=True),
    }

    for path, report in reports.items():
        aggregate = _aggregate(report)
        assert len(aggregate) == 1, path
        assert aggregate[0]["details"] == expected_details, path
        assert any(
            issue.code == "virtual_source_analysis_incomplete"
            for issue in report.completeness.issues
        ), path
        assert coverage_signal(report.completeness).state == expected_state, path
    reference = _aggregate(reports["local-legacy"])
    assert all(_aggregate(report) == reference for report in reports.values())
