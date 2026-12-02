"""FIX-R3A2 items 1 and 2: one threshold note per file, informational on every status surface.

1. The partial-parse replay lowers a replayed finding's confidence (`mark_replayed_finding`) and then
   checked it against `rules.min_confidence` on its own: a replayed flow the threshold removed vanished
   silently, and each recovered fragment's engine could add a threshold note of its own. Every removal
   of a file now goes into ONE `confidence_threshold_filtered` event with merged counts.
2. That note records a filter the user asked for, not incomplete analysis. It stays visible (JSON
   completeness issue, CLI `Threshold` row, dashboard banner) but no status or verdict counts it: the
   report status of every producer, `AnalysisCompleteness.is_complete`, the public projection, the
   privileged MCP completeness view, SARIF and the per-asset statuses. `checkpoint_persistence_failed`
   (an analysis note) keeps its status effect.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib
import io
import json
from pathlib import Path
from typing import Any

import pytest
from rich.console import Console

import bundleInspector.cli as cli_module
import bundleInspector.core.local_asset_execution as local_execution
import bundleInspector.core.orchestrator as orchestrator_module
from bundleInspector.config import Config, CrawlerConfig, ParserConfig, RuleConfig
from bundleInspector.core.asset_analysis_coverage import (
    AssetCoverageProducerStatusV2,
    AssetCoverageStateV2,
    build_asset_analysis_coverage,
)
from bundleInspector.core.asset_executor import SlotOutcome
from bundleInspector.core.completeness_semantics import coverage_signal
from bundleInspector.core.orchestrator import Orchestrator
from bundleInspector.core.resume_policy import RESUME_SIGNATURE_KEY, report_matches_resume_signature
from bundleInspector.correlator.graph import CorrelationGraph
from bundleInspector.mcp_server.privileged import PrivilegedAnalysisProjector
from bundleInspector.reporter.dashboard_viewmodel import build_view_model
from bundleInspector.reporter.public_view import PublicReportProjector
from bundleInspector.reporter.sarif_reporter import SARIFReporter
from bundleInspector.rules.base import BaseRule, RuleResult
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    AnalysisCompleteness,
    Category,
    CompletenessIssue,
    CompletenessStatus,
    Confidence,
    JSAsset,
    Report,
    Severity,
)
from tests.fixtures.fixrx_hostile_corpus import analyze

_REASON = "confidence_threshold_filtered"
_KEY = b"k" * 32
_BROKEN = "\n\nvar broken = ;\n\n"
# A LOW secret the main pass keeps, and a data flow only the fragment replay recovers (LOW once marked).
_PARTIAL = 'var api_key = "abcd1234efgh5678";\nvar x = location.hash;\ndocument.body.innerHTML = x;' + _BROKEN


def _engine(min_confidence: str) -> RuleEngine:
    engine = RuleEngine(RuleConfig(min_confidence=min_confidence))
    engine.register_defaults()
    return engine


def _threshold_events(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [event for event in events if event.get("reason") == _REASON]


# ------------------------------------------------------------------------ item 1: replay accounting


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
def test_a_replayed_finding_the_threshold_removes_is_counted_in_the_files_one_note(hinted: bool) -> None:
    low = analyze(_PARTIAL, hinted=hinted, engine=_engine("low"))
    assert {(f.rule_id, f.confidence.value) for f in low.findings} >= {
        ("secret-detector", "low"), ("taint-flow-detector", "low"),
    }
    result = analyze(_PARTIAL, hinted=hinted, engine=_engine("medium"))
    assert not [f for f in result.findings if f.confidence.value == "low"]
    (event,) = _threshold_events(result.events)
    assert event["filtered_count"] == 2
    assert event["filtered_by_rule"] == {"secret-detector": 1, "taint-flow-detector": 1}
    assert event["filtered_by_category"] == {"secret": 1, "sink": 1}
    assert event["filtered_by_lane"] == {"other": 2}
    assert event["min_confidence"] == "medium" and "partial_parse_fragment" not in event


class _FixedFlags(BaseRule):
    """A stand-in for the replayed `flag-detector` with fixed results: `sharedFlag` (LOW) on every
    pass, the file's own included; `fragmentFlag` (LOW) and `loweredFlag` (HIGH, which the partial-parse
    mark lowers to MEDIUM) only on a complete program, that is on the recovered fragment."""

    id = "flag-detector"
    name = "fixed flags"
    category = Category.FLAG
    severity = Severity.LOW

    def match(self, ir: Any, context: Any) -> Any:
        yield self._result("sharedFlag", 1, 4, Confidence.LOW)
        if not (ir.raw_ast or {}).get("partial"):
            yield self._result("fragmentFlag", 2, 4, Confidence.LOW)
            yield self._result("loweredFlag", 2, 20, Confidence.HIGH)

    def _result(self, value: str, line: int, column: int, confidence: Confidence) -> RuleResult:
        return RuleResult(
            rule_id=self.id, category=self.category, severity=self.severity, confidence=confidence,
            title=value, description=value, extracted_value=value, value_type="feature_flag",
            line=line, column=column,
        )


_FIXED_SOURCE = "var sharedFlag = 1;\nvar fragmentFlag = 2, loweredFlag = 3;" + _BROKEN


def _fixed_engine(min_confidence: str) -> RuleEngine:
    engine = RuleEngine(RuleConfig(min_confidence=min_confidence))
    engine.register(_FixedFlags())
    return engine


def test_each_removal_is_counted_once_across_the_file_and_its_fragments() -> None:
    low = analyze(_FIXED_SOURCE, hinted=True, engine=_fixed_engine("low"))
    assert sorted((f.extracted_value, f.confidence.value) for f in low.findings) == [
        ("fragmentFlag", "low"), ("loweredFlag", "medium"), ("sharedFlag", "low"),
    ]
    result = analyze(_FIXED_SOURCE, hinted=True, engine=_fixed_engine("high"))
    assert result.findings == []
    # The three findings the `low` run publishes: `sharedFlag` once although the fragment's own
    # analysis removed it again, `fragmentFlag` from the fragment, `loweredFlag` after the mark.
    (event,) = _threshold_events(result.events)
    assert event["filtered_count"] == 3
    assert event["filtered_by_rule"] == {"flag-detector": 3}
    assert event["min_confidence"] == "high"


def test_a_fragment_engines_own_threshold_note_is_not_merged_as_a_second_event() -> None:
    from bundleInspector.rules.base import AnalysisContext
    from bundleInspector.rules.partial_parse_recovery import RecoveredFragment

    context = AnalysisContext(file_url="f.js", file_hash="h", source_content="")
    fragment_context = AnalysisContext(file_url="f.js", file_hash="h#f", source_content="")
    fragment_context.metadata["analysis_incomplete"] = [
        {"component": "rule_engine", "phase": "post_process", "reason": _REASON, "min_confidence": "medium",
         "filtered_count": 2, "filtered_by_lane": {"other": 2}, "filtered_by_category": {"sink": 2},
         "filtered_by_rule": {"taint-flow-detector": 2}},
        {"component": "taint_detector", "reason": "fixture_cap", "partial_results": True},
    ]
    fragment = RecoveredFragment(start=0, end=0, start_line=3, end_line=4, statements=())
    assert RuleEngine._merge_fragment_events(context, fragment_context, fragment) == 1
    assert context.metadata["analysis_incomplete"] == [
        {"component": "taint_detector", "reason": "fixture_cap", "partial_results": True,
         "partial_parse_fragment": [3, 4]},
    ]


def test_the_default_threshold_records_no_note_on_a_partial_file() -> None:
    assert _threshold_events(analyze(_PARTIAL, hinted=True, engine=_engine("low")).events) == []


# ------------------------------------------------------------------- item 2: informational status


def _issue(details: dict[str, Any], code: str = "rule_analysis_incomplete", stage: str = "analyze") -> CompletenessIssue:
    return CompletenessIssue(code=code, stage=stage, message="m", affected_count=1, details=details)


_NOTE = {"component": "rule_engine", "phase": "post_process", "reason": _REASON, "min_confidence": "medium",
         "filtered_count": 2, "filtered_by_lane": {"lane_b": 2}, "filtered_by_category": {"endpoint": 2},
         "filtered_by_rule": {"endpoint-detector": 2}}
_CHECKPOINT = _issue({}, code="checkpoint_persistence_failed", stage="report")
_LOSS = _issue({"component": "public_config_detector", "reason": "ast_node_cap", "partial_results": True})


def _informational_events() -> Any:
    return importlib.import_module("bundleInspector.core.informational_events")


def test_the_predicate_names_only_the_threshold_note() -> None:
    informational_events = _informational_events()
    assert informational_events.is_informational_issue(_issue(_NOTE))
    assert informational_events.is_informational_issue(_issue(_NOTE).model_dump(mode="json"))
    assert not informational_events.is_informational_issue(_CHECKPOINT)
    assert not informational_events.is_informational_issue(_LOSS)
    assert not informational_events.is_informational_issue(_issue(_NOTE, code="asset_analysis_incomplete"))


@pytest.mark.parametrize(
    ("issues", "complete"),
    [
        ([_issue(_NOTE)], True),
        ([_issue(_NOTE), _CHECKPOINT], False),
        ([_CHECKPOINT], False),
        ([_issue(_NOTE), _LOSS], False),
    ],
    ids=["note-only", "note-and-checkpoint", "checkpoint", "note-and-loss"],
)
def test_orchestrator_status_and_is_complete_ignore_only_the_note(issues: list[CompletenessIssue], complete: bool) -> None:
    orchestrator = Orchestrator(Config())
    orchestrator._completeness_issues = list(issues)
    completeness = orchestrator._build_completeness()
    expected = CompletenessStatus.COMPLETE if complete else CompletenessStatus.PARTIAL
    assert completeness.status is expected
    assert completeness.is_complete is complete
    assert completeness.issues == issues


def _report(*issues: CompletenessIssue, status: CompletenessStatus = CompletenessStatus.COMPLETE) -> Report:
    return Report(job_id="r3a2", completeness=AnalysisCompleteness(status=status, issues=list(issues)))


def test_public_projection_keeps_the_note_listed_but_complete() -> None:
    view = PublicReportProjector(_KEY).project(_report(_issue(_NOTE))).completeness
    assert (view.status, view.is_complete, view.issue_count) == ("complete", True, 1)
    assert view.issues[0].code == "rule_analysis_incomplete"
    other = PublicReportProjector(_KEY).project(
        _report(_issue(_NOTE), _CHECKPOINT, status=CompletenessStatus.PARTIAL)
    ).completeness
    assert (other.status, other.is_complete, other.issue_count) == ("partial", False, 2)


def test_privileged_completeness_view_treats_the_note_as_no_reduced_coverage() -> None:
    projector = PrivilegedAnalysisProjector(_KEY)
    view = projector.completeness(_report(_issue(_NOTE)))
    assert (view.status, view.total, view.returned, view.stage_completeness) == ("complete", 0, 0, ())
    mixed = projector.completeness(_report(_issue(_NOTE), _CHECKPOINT, status=CompletenessStatus.PARTIAL))
    assert (mixed.status, mixed.total, mixed.returned) == ("partial", 1, 1)
    assert [stage.stage.value for stage in mixed.stage_completeness] == ["report"]


def test_sarif_and_dashboard_report_a_complete_analysis() -> None:
    report = _report(_issue(_NOTE))
    sarif = json.loads(SARIFReporter().generate(report))
    assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is True
    coverage = build_view_model(report)["coverage"]
    assert (coverage["status"], coverage["is_complete"], coverage["signal"]["state"]) == ("complete", True, "complete")
    assert coverage["confidence_threshold"]["filtered_count"] == 2
    assert coverage_signal(report.completeness).state == "complete"


def test_cli_summary_shows_the_threshold_row_on_a_complete_report(monkeypatch: pytest.MonkeyPatch) -> None:
    buffer = io.StringIO()
    monkeypatch.setattr(cli_module, "console", Console(file=buffer, width=240, color_system=None))
    cli_module._print_summary(_report(_issue(_NOTE)))
    text = buffer.getvalue()
    assert "2 results below rules.min_confidence=medium not reported (lane b 2)" in text
    coverage_line = next(line for line in text.splitlines() if "Coverage" in line)
    assert "complete" in coverage_line and "analysis note" not in coverage_line


@pytest.mark.parametrize(
    ("issues", "reusable"),
    [([_issue(_NOTE)], True), ([_issue(_NOTE), _CHECKPOINT], False), ([_LOSS], False)],
    ids=["note-only", "note-and-checkpoint", "loss"],
)
def test_a_stored_report_with_only_the_note_is_reused_on_resume(
    issues: list[CompletenessIssue], reusable: bool,
) -> None:
    report = Report(
        job_id="job-a", seed_urls=["https://example.test"], config={RESUME_SIGNATURE_KEY: "signature"},
        completeness=AnalysisCompleteness(status=CompletenessStatus.COMPLETE, issues=issues),
    )
    assert report_matches_resume_signature(
        report, expected_job_id="job-a", seed_urls=["https://example.test"], expected_signature="signature",
    ) is reusable


def test_the_shadow_asset_coverage_record_treats_the_note_as_complete() -> None:
    from tests.test_core.test_asset_analysis_coverage import _request

    complete = build_asset_analysis_coverage(_request(completeness=AnalysisCompleteness(issues=[_issue(_NOTE)])))
    assert complete.telemetry.status is AssetCoverageProducerStatusV2.AVAILABLE
    assert complete.coverage is not None and complete.coverage.state is AssetCoverageStateV2.COMPLETE
    assert complete.coverage.capability_gaps == ()
    mixed = build_asset_analysis_coverage(_request(completeness=AnalysisCompleteness(
        status=CompletenessStatus.PARTIAL, issues=[_issue(_NOTE), _CHECKPOINT],
    )))
    assert mixed.coverage is not None and mixed.coverage.state is AssetCoverageStateV2.PARTIAL
    assert mixed.coverage.capability_gaps == ("legacy-completeness.partial",)


def test_performance_statuses_ignore_the_note() -> None:
    from bundleInspector.core import asset_analyzer

    events: list[dict[str, Any]] = []
    observation = [False]
    token = asset_analyzer._virtual_source_partial_observation.set(observation)
    try:
        asset_analyzer._append_virtual_source_event(events, dict(_NOTE, source_hash="s", virtual_source=True))
        assert events and observation == [False]
        asset_analyzer._append_virtual_source_event(
            events, {"component": "virtual_source_rules", "reason": "cap", "source_hash": "s"},
        )
        assert observation == [True]
    finally:
        asset_analyzer._virtual_source_partial_observation.reset(token)
    assert _informational_events().status_events([dict(_NOTE)]) == []


# --------------------------------------------- item 2 end to end: every producer under `medium`

# Its only analysis event under `medium` is the threshold note (the LOW FAKE secret is filtered).
_SOURCE = 'var api_key = "abcd1234efgh5678";\nfetch("/api/v1/items/1",{method:"DELETE"});\n'


async def _in_process_slots(task: Any, payloads: Any, **kwargs: Any) -> list[Any]:
    kwargs["initializer"](*kwargs["initargs"])
    for payload in payloads:
        outcome = SlotOutcome(payload[0], value=await asyncio.to_thread(task, payload))
        await kwargs["on_result"](outcome)
    return []


async def _in_process_batches(task: Any, payloads: list[Any], **kwargs: Any) -> list[Any]:
    kwargs["initializer"](*kwargs["initargs"])
    return [await asyncio.to_thread(task, payload) for payload in payloads]


async def _noop(*_args: Any, **_kwargs: Any) -> None:
    return None


async def _persist_ok(*_args: Any, **_kwargs: Any) -> bool:
    return True


async def _local(tmp_path: Path, execution: str) -> Report:
    root = tmp_path / f"local-{execution}"
    root.mkdir()
    path = root / "bundle.js"
    path.write_text(_SOURCE, encoding="utf-8")
    config = Config(
        cache_dir=root / "cache", job_id=f"r3a2-{execution}",
        performance={"execution": execution, "workers": 1, "worker_start_timeout_s": 30.0},
    )
    config.rules.min_confidence = "medium"
    report = await cli_module._run_local_analysis(
        [str(path)], recursive=False, include_json=False, verbose=False, quiet=True, config=config,
    )
    assert isinstance(report, Report)
    return report


async def _remote(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, parallel: bool) -> Report:
    config = Config(
        cache_dir=tmp_path / f"remote-{parallel}", job_id=f"r3a2-remote-{str(parallel).lower()}",
        crawler=CrawlerConfig(use_headless=False), parser=ParserConfig(beautify=False, resolve_sourcemaps=False),
    )
    config.rules.min_confidence = "medium"
    orchestrator = Orchestrator(config)
    orchestrator._seed_urls = ["https://example.test"]
    monkeypatch.setattr(orchestrator, "_persist_ast", _noop)
    monkeypatch.setattr(orchestrator, "_store_checkpoint", _noop)
    monkeypatch.setattr(orchestrator, "_persist_report", _persist_ok)
    if parallel:
        monkeypatch.setenv("BUNDLEINSPECTOR_PARALLEL", "2")
    else:
        monkeypatch.delenv("BUNDLEINSPECTOR_PARALLEL", raising=False)
    content = _SOURCE.encode()
    assets = [JSAsset(url="https://example.test/bundle.js", content=content,
                      content_hash=hashlib.sha256(content).hexdigest(), is_first_party=True)]
    if not parallel:
        await orchestrator._stage_parse(assets)
    findings = await orchestrator._stage_analyze(assets)
    return await orchestrator._stage_report(orchestrator._seed_urls, assets, findings, CorrelationGraph())


async def test_every_producer_reports_a_complete_analysis_with_the_note_visible(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(local_execution, "run_configured_asset_slots", _in_process_slots)
    monkeypatch.setattr(orchestrator_module, "_run_bounded_process_batches", _in_process_batches)
    reports = {
        "local-legacy": await _local(tmp_path, "legacy"),
        "local-isolated": await _local(tmp_path, "isolated"),
        "remote-serial": await _remote(tmp_path, monkeypatch, parallel=False),
        "remote-parallel": await _remote(tmp_path, monkeypatch, parallel=True),
    }
    for path, report in reports.items():
        notes = [issue for issue in report.completeness.issues if (issue.details or {}).get("reason") == _REASON]
        assert len(notes) == 1, path
        assert notes[0].details["filtered_by_rule"] == {"secret-detector": 1}, path
        assert len(report.completeness.issues) == 1, (path, report.completeness.issues)
        assert report.completeness.status is CompletenessStatus.COMPLETE, (path, report.completeness.issues)
        assert report.completeness.is_complete is True, path
        assert not [f for f in report.findings if f.confidence.value == "low"], path
        assert [f.value_type for f in report.findings if f.rule_id == "endpoint-detector"] == ["api_endpoint"], path
