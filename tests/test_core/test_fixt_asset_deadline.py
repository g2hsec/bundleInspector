"""FIX-T D5/D6: per-asset finalization under a work deadline, and the shared annotation work.

A fake monotonic clock drives `core.analysis_deadline`, so every instant is reached exactly where
the test moves the clock (no real waiting, no load sensitivity).
"""

from __future__ import annotations

import gc
import hashlib
import random
import time
from typing import Any

import pytest

from bundleInspector.config import Config
from bundleInspector.core import analysis_deadline
from bundleInspector.core.analysis_deadline import (
    AnalysisDeadlineReached,
    WorkDeadline,
    activate,
    run_with_work_deadline,
)
from bundleInspector.core.asset_analyzer import (
    AssetAnalyzer,
    _innermost_enclosing_scopes,
    _virtual_event_summary,
)
from bundleInspector.core.completeness_semantics import COVERAGE_LOSS, coverage_class
from bundleInspector.core.dedup import DedupCache
from bundleInspector.core.local_asset_execution import asset_aggregate_issue_details
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.parser.ir_builder import IRBuilder, build_ir
from bundleInspector.parser.js_parser import JSParser, parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors.debug import DebugDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import FunctionDef, JSAsset

_SECOND = 1_000_000_000
_SECRET = 'const awsKey = "AKIAIOSFODNN7EXAMPLA";\n'
_ENDPOINT = 'fetch("/api/orders", {method: "POST"});\n'


class _Clock:
    """The only clock `core.analysis_deadline` reads during a test."""

    def __init__(self) -> None:
        self.now = 0

    def monotonic_ns(self) -> int:
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> _Clock:
    fake = _Clock()
    monkeypatch.setattr(analysis_deadline, "time", fake)
    return fake


def _window() -> WorkDeadline:
    return WorkDeadline.ending_at(100 * _SECOND, 100.0)


def _analyzer() -> AssetAnalyzer:
    config = Config()
    engine = RuleEngine(config.rules)
    engine.register_defaults()
    return AssetAnalyzer(
        JSParser.from_parser_config(config.parser),
        IRBuilder.from_parser_config(config.parser),
        engine,
        DedupCache(),
    )


def _asset(source: str) -> JSAsset:
    content = source.encode()
    return JSAsset(
        url="https://example.test/bundle.js",
        content=content,
        content_hash=hashlib.sha256(content).hexdigest(),
        is_first_party=True,
    )


def _sourcemap(*entries: tuple[str, str]) -> SourceMapInfo:
    return SourceMapInfo(
        url=None,
        content=None,
        is_inline=True,
        sources=[path for path, _ in entries],
        sources_content=[content for _, content in entries],
        mappings="",
    )


def _filler(count: int) -> str:
    """Enough AST nodes for the sampled finish-instant checks of the annotation walks."""
    return "".join(f"function helper{index}(a, b){{ return a + b * {index}; }}\n" for index in range(count))


def _deadline_events(events: list[dict[str, Any]]) -> list[tuple[str, str]]:
    return [
        (str(event["component"]), str(event["phase"]))
        for event in events
        if event.get("reason") == "analysis_deadline" and "phase" in event
    ]


def test_soft_instant_passed_after_parse_starts_no_rule(clock: _Clock) -> None:
    analyzer = _analyzer()
    native_parse = analyzer.parser.parse

    def slow_parse(code: str, **kwargs: Any) -> Any:
        result = native_parse(code, **kwargs)
        clock.now = 76 * _SECOND  # parse + IR ran past the soft instant
        return result

    analyzer.parser.parse = slow_parse  # type: ignore[method-assign]
    asset = _asset(_SECRET + _ENDPOINT)
    events: list[dict[str, Any]] = []
    sourcemap = _sourcemap(("src/a.js", _SECRET), ("src/b.js", _ENDPOINT))
    with activate(_window()):
        findings = analyzer.analyze_asset_standalone(asset, None, sourcemap, events)

    assert findings == []
    assert asset.parse_success is True
    rule_ids = [rule.id for rule in analyzer.rule_engine.rules]
    assert sorted(component for component, _ in _deadline_events(events)) == sorted(rule_ids)
    assert {phase for _, phase in _deadline_events(events)} == {"not_started"}
    assert {
        "component": "virtual_source",
        "reason": "analysis_deadline",
        "skipped_sources": 2,
        "partial_results": True,
    } in events
    assert asset.parse_errors.count("analysis deadline reached (100s): rule analysis incomplete") == 1
    assert (
        "virtual source analysis incomplete (component=virtual_source; reason=analysis_deadline)"
        in asset.parse_errors
    )


def test_soft_instant_passed_between_rules_returns_the_completed_rules(
    clock: _Clock, monkeypatch: pytest.MonkeyPatch,
) -> None:
    native_match = DebugDetector.match

    def late_debug(self: DebugDetector, ir: Any, context: AnalysisContext) -> Any:
        clock.now = 76 * _SECOND  # the window's soft instant passes during the cheap tier
        return native_match(self, ir, context)

    monkeypatch.setattr(DebugDetector, "match", late_debug)
    analyzer = _analyzer()
    asset = _asset(_SECRET + _ENDPOINT)
    events: list[dict[str, Any]] = []
    with activate(_window()):
        findings = analyzer.analyze_asset_standalone(asset, None, None, events)

    assert any(finding.rule_id == "secret-detector" for finding in findings)
    assert not any(finding.rule_id == "endpoint-detector" for finding in findings)
    not_started = {component for component, phase in _deadline_events(events) if phase == "not_started"}
    assert {"endpoint-detector", "taint-flow-detector"} <= not_started
    assert "secret-detector" not in not_started and "debug-detector" not in not_started
    assert asset.parse_errors.count("analysis deadline reached (100s): rule analysis incomplete") == 1


def test_annotation_stopped_at_the_finish_instant_keeps_and_maps_the_findings(
    clock: _Clock, monkeypatch: pytest.MonkeyPatch,
) -> None:
    analyzer = _analyzer()
    source = _SECRET + _ENDPOINT + _filler(600)
    native_analyze = analyzer.rule_engine.analyze

    def rules_then_late(ir: Any, context: AnalysisContext) -> Any:
        found = native_analyze(ir, context)
        clock.now = 96 * _SECOND  # every rule completed; the finish instant passes now
        return found

    mapped: list[int] = []
    native_map = analyzer._apply_mappings

    def recording_map(findings: Any, line_mapper: Any, sourcemap: Any) -> None:
        mapped.append(len(findings))
        native_map(findings, line_mapper, sourcemap)

    monkeypatch.setattr(analyzer.rule_engine, "analyze", rules_then_late)
    monkeypatch.setattr(analyzer, "_apply_mappings", recording_map)
    asset = _asset(source)
    events: list[dict[str, Any]] = []
    with activate(_window()):
        findings = analyzer.analyze_asset_standalone(asset, None, None, events)

    plain = _analyzer().analyze_asset_standalone(_asset(source), None, None, [])
    assert [(f.rule_id, f.extracted_value) for f in findings] == [(f.rule_id, f.extracted_value) for f in plain]
    assert all("imports" not in finding.metadata for finding in findings)
    assert all("imports" in finding.metadata for finding in plain)
    assert {"component": "asset_enrichment", "reason": "failed", "partial_results": True} in events
    assert "asset analysis incomplete (component=asset_enrichment; reason=failed)" in asset.parse_errors
    assert mapped == [len(findings)]
    assert _deadline_events(events) == []


def test_prebuilt_ir_annotation_stopped_at_the_finish_instant(clock: _Clock, monkeypatch) -> None:
    analyzer = _analyzer()
    source = _SECRET + _filler(600)
    parsed = parse_js(source)
    ir = build_ir(parsed.ast, "bundle.js", "h")
    context = AnalysisContext(file_url="bundle.js", file_hash="h", source_content=source)
    native_analyze = analyzer.rule_engine.analyze

    def rules_then_late(ir: Any, context: AnalysisContext) -> Any:
        found = native_analyze(ir, context)
        clock.now = 96 * _SECOND
        return found

    mapped: list[int] = []
    monkeypatch.setattr(analyzer.rule_engine, "analyze", rules_then_late)
    monkeypatch.setattr(analyzer, "_apply_mappings", lambda findings, *_: mapped.append(len(findings)))
    with activate(_window()):
        findings = analyzer.analyze_prebuilt_ir(ir, context)

    assert any(finding.rule_id == "secret-detector" for finding in findings)
    assert {"component": "asset_enrichment", "reason": "failed", "partial_results": True} in (
        context.metadata["analysis_incomplete"]
    )
    assert mapped == [len(findings)]


def test_cross_module_summary_stopped_at_the_finish_instant_is_disclosed(clock: _Clock, monkeypatch) -> None:
    analyzer = _analyzer()
    source = (
        'import { v } from "./origin.js";\n'
        'const el = document.getElementById("o");\nel.innerHTML = v;\n' + _filler(600)
    )
    native_analyze = analyzer.rule_engine.analyze

    def rules_then_late(ir: Any, context: AnalysisContext) -> Any:
        found = native_analyze(ir, context)
        clock.now = 96 * _SECOND
        return found

    monkeypatch.setattr(analyzer.rule_engine, "analyze", rules_then_late)
    events: list[dict[str, Any]] = []
    with activate(_window()):
        findings = analyzer.analyze_asset_standalone(_asset(source), None, None, events)
    assert getattr(findings, "cross_module_summary", None) is None
    assert {"component": "cross_module_taint", "reason": "summary_failed", "partial_results": True} in events
    plain = _analyzer().analyze_asset_standalone(_asset(source), None, None, [])
    assert getattr(plain, "cross_module_summary", None) is not None


def test_deadline_summaries_and_aggregate_are_coverage_loss() -> None:
    event = {
        "component": "endpoint-detector", "reason": "analysis_deadline", "phase": "interrupted",
        "partial_results": True, "deadline_seconds": 85.1934,
    }
    summary = _virtual_event_summary(event)
    assert summary == "analysis deadline reached (85.1934s): rule analysis incomplete"
    assert _virtual_event_summary({**event, "component": "taint-flow-detector", "phase": "not_started"}) == summary
    assert _virtual_event_summary({k: v for k, v in event.items() if k != "deadline_seconds"}) == (
        "analysis deadline reached: rule analysis incomplete"
    )
    assert asset_aggregate_issue_details([summary], [event]) == {}
    assert coverage_class({"code": "rule_analysis_incomplete", "details": event}) == COVERAGE_LOSS
    enrichment = {"component": "asset_enrichment", "reason": "failed", "partial_results": True}
    enrichment_summary = _virtual_event_summary(enrichment)
    assert asset_aggregate_issue_details([enrichment_summary], [enrichment]) == {"coverage_preserved": True}
    assert asset_aggregate_issue_details([enrichment_summary, summary], [enrichment, event]) == {}
    # Events that are not caused by the deadline keep their summaries.
    assert _virtual_event_summary({"component": "endpoint-detector", "reason": "work_cap"}) is None


def test_file_metadata_is_computed_once_per_ir_and_released_with_it(monkeypatch) -> None:
    analyzer = _analyzer()
    calls: list[int] = []
    native = analyzer._compute_file_metadata

    def counted(asset: Any, ir: Any) -> Any:
        calls.append(id(ir))
        return native(asset, ir)

    monkeypatch.setattr(analyzer, "_compute_file_metadata", counted)
    source = _SECRET + "export function f(){ return 1; }\n"
    findings = analyzer.analyze_asset_standalone(_asset(source), None, None, [])
    parsed = parse_js(source)
    ir = build_ir(parsed.ast, "bundle.js", "h")
    first, second = findings[0].model_copy(deep=True), findings[0].model_copy(deep=True)
    first.metadata.clear()
    second.metadata.clear()
    calls.clear()
    analyzer._annotate_finding_metadata(None, ir, [first])
    analyzer._annotate_finding_metadata(None, ir, [second])
    assert len(calls) == 1
    assert first.metadata == second.metadata
    # A different IR is computed again; a collected IR drops the memo.
    other = build_ir(parse_js(source).ast, "bundle.js", "h")
    analyzer._annotate_finding_metadata(None, other, [findings[0].model_copy(deep=True)])
    assert len(calls) == 2
    del ir, other
    gc.collect()
    assert analyzer._file_metadata_memo is None


def test_a_failed_file_metadata_computation_is_not_remembered(monkeypatch) -> None:
    analyzer = _analyzer()
    findings = analyzer.analyze_asset_standalone(_asset(_SECRET), None, None, [])
    ir = build_ir(parse_js(_SECRET).ast, "bundle.js", "h")
    native = analyzer._compute_file_metadata
    attempts = {"count": 0}

    def fails_once(asset: Any, ir: Any) -> Any:
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise RecursionError("deep")
        return native(asset, ir)

    monkeypatch.setattr(analyzer, "_compute_file_metadata", fails_once)
    with pytest.raises(RecursionError):
        analyzer._annotate_finding_metadata(None, ir, [findings[0].model_copy(deep=True)])
    analyzer._annotate_finding_metadata(None, ir, [findings[0].model_copy(deep=True)])
    assert attempts["count"] == 2


def _reference_parents(defs: list[FunctionDef]) -> list[str | None]:
    """The former every-pair scan of `_build_scope_parent_map`."""
    answers: list[str | None] = []
    for func_def in defs:
        candidates = [
            candidate
            for candidate in defs
            if candidate.scope != func_def.scope
            and candidate.line <= func_def.line
            and candidate.end_line >= func_def.end_line
        ]
        if not candidates:
            answers.append(None)
            continue
        candidates.sort(key=lambda candidate: (candidate.end_line - candidate.line, candidate.line))
        answers.append(candidates[0].scope)
    return answers


@pytest.mark.parametrize("seed", range(40))
def test_innermost_enclosing_scopes_equal_the_every_pair_scan(seed: int) -> None:
    rng = random.Random(seed)
    count = rng.randint(1, 120)
    lines = rng.randint(1, 12)  # few lines: ties, equal ranges and minified-style one-liners
    scopes = [f"s{index}" for index in range(rng.randint(1, max(1, count // 2)))]
    defs = []
    for index in range(count):
        line = rng.randint(1, lines)
        end = line + rng.randint(-2, 6) if rng.random() < 0.9 else 0
        defs.append(FunctionDef(name=f"f{index}", scope=rng.choice(scopes), line=line, end_line=end))
    assert _innermost_enclosing_scopes(defs) == _reference_parents(defs)


def _reference_scope_parents(function_defs: list[FunctionDef]) -> dict[str, list[str]]:
    """The former `_build_scope_parent_map` (every-pair scan), kept as the oracle."""
    normalized = [d for d in function_defs if getattr(d, "scope", "") and getattr(d, "line", 0) > 0]
    parent_map: dict[str, str] = {}
    for func_def, parent in zip(normalized, _reference_parents(normalized), strict=True):
        if parent is not None:
            parent_map[func_def.scope] = parent
    scope_parents: dict[str, list[str]] = {}
    for scope in parent_map:
        ancestors: list[str] = []
        seen: set[str] = set()
        current = parent_map.get(scope)
        while current and current not in seen:
            ancestors.append(current)
            seen.add(current)
            current = parent_map.get(current)
        if ancestors:
            scope_parents[scope] = ancestors
    return scope_parents


@pytest.mark.parametrize(
    "source",
    [
        "function outer(){ function inner(){ return () => 1; } const g = function(){ "
        "return function deepest(){}; }; return inner; }\n" * 3 + _filler(50),
        # minified style: every function on one line
        "".join(f"function m{index}(){{return function(){{return {index}}}}}" for index in range(60)),
    ],
    ids=["nested", "one-line"],
)
def test_scope_parent_map_is_unchanged_on_real_trees(source: str) -> None:
    ir = build_ir(parse_js(source).ast, "bundle.js", "h")
    built = _analyzer()._build_scope_parent_map(ir.function_defs)
    assert list(built.items()) == list(_reference_scope_parents(ir.function_defs).items())


def test_an_escaped_deadline_becomes_the_parents_timeout() -> None:
    def escapes(_payload: object) -> object:
        raise AnalysisDeadlineReached

    with pytest.raises(TimeoutError, match=r"asset work exceeded 2\.500s"):
        run_with_work_deadline(escapes, time.monotonic_ns() + 10 * _SECOND, 2.5, None)
    assert run_with_work_deadline(lambda payload: payload, time.monotonic_ns() + _SECOND, 1.0, 7) == 7
