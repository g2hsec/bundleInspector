"""Opt-in observations preserve native stage, asset and generator behavior."""

from __future__ import annotations

import hashlib
import json
from asyncio import CancelledError
from types import SimpleNamespace

import pytest

import bundleInspector.core.asset_analyzer as asset_analyzer_module
import bundleInspector.rules.engine as rule_engine_module
from bundleInspector.config import Config, RuleConfig
from bundleInspector.core.asset_analyzer import AssetAnalyzer
from bundleInspector.core.dedup import DedupCache
from bundleInspector.core.performance_metrics import PerformanceCollector, activate_collector
from bundleInspector.core.progress import PipelineStage, ProgressTracker
from bundleInspector.normalizer.sourcemap import SourceMapInfo
from bundleInspector.parser.ir_builder import IRBuilder
from bundleInspector.parser.js_parser import JSParser
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import (
    Category,
    Confidence,
    IntermediateRepresentation,
    JSAsset,
    Severity,
)


def _signature(findings):
    return sorted(
        (
            f.rule_id,
            f.extracted_value,
            f.evidence.line,
            tuple(sorted((key, str(value)) for key, value in f.metadata.items())),
        )
        for f in findings
    )


def test_standalone_asset_observation_preserves_native_findings_and_raw_byte_counts():
    source = b'fetch("/api/performance-probe");'

    def analyze():
        config = Config()
        engine = RuleEngine(config.rules)
        engine.register_defaults()
        analyzer = AssetAnalyzer(JSParser(tolerant=True), IRBuilder(), engine, DedupCache())
        asset = JSAsset(
            url="https://fixture.invalid/private-source.js",
            content=source,
            content_hash=hashlib.sha256(source).hexdigest(),
            is_first_party=True,
        )
        return analyzer.analyze_asset_standalone(asset, None, None), asset

    baseline, baseline_asset = analyze()
    collector = PerformanceCollector(mode="diagnostic")
    with activate_collector(collector):
        observed, observed_asset = analyze()
    receipt = collector.finish()
    assert baseline and _signature(observed) == _signature(baseline)
    assert observed_asset.ast_hash == baseline_asset.ast_hash
    assert observed_asset.parse_errors == baseline_asset.parse_errors
    assert receipt["work"]["asset"]["admitted"] == {"count": 1, "bytes": len(source)}
    status = "partial" if observed_asset.parse_errors else "completed"
    assert receipt["work"]["asset"][status] == {"count": 1, "bytes": len(source)}
    for other in ("completed", "partial", "failed", "cancelled", "not_started"):
        if other != status:
            assert receipt["work"]["asset"][other] == {"count": 0, "bytes": 0}
    for phase in ("parse", "ast_serialize", "ir", "rules", "annotate", "map"):
        assert receipt["phases"][phase]["count"] == 1
    serialized = json.dumps(receipt)
    assert "private-source.js" not in serialized
    assert "/api/performance-probe" not in serialized


def test_progress_callbacks_and_cancelled_span_remain_distinct():
    collector = PerformanceCollector()
    callbacks = []
    progress = ProgressTracker(on_stage_start=callbacks.append)
    with activate_collector(collector):
        progress.start_stage(PipelineStage.NORMALIZE, total=1)
        progress.update()
        progress.complete_stage()
        progress.start_stage(PipelineStage.PARSE, total=1)
        progress.cancel()
        progress.complete()
    receipt = collector.finish()
    assert callbacks == [PipelineStage.NORMALIZE, PipelineStage.PARSE]
    assert progress.completed_at is None and progress.is_cancelled
    assert progress.get_summary()["stages"]["normalize"]["completed"] == 1
    assert receipt["phases"]["normalize"]["completed"] == 1
    assert receipt["phases"]["parse"]["cancelled"] == 1
    assert receipt["terminal"]["analysis"] is None


class _YieldThenFail(BaseRule):
    id = "https://fixture.invalid/private-detector-token"
    category = Category.ENDPOINT

    def match(self, ir, context):
        yield RuleResult(
            rule_id=self.id,
            category=Category.ENDPOINT,
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            title="fixed fixture",
            description="fixed fixture",
            extracted_value="/preserved",
            value_type="url",
            line=1,
            column=0,
        )
        raise RuntimeError("private-exception-token")


def test_generator_cost_covers_iteration_and_preserves_contained_failure():
    engine = RuleEngine(RuleConfig(enabled_categories=["endpoint"]))
    engine.register(_YieldThenFail())
    ir = IntermediateRepresentation(file_url="file:///private-input.js", file_hash="fixture")

    def context():
        return AnalysisContext(
            file_url=ir.file_url, file_hash=ir.file_hash, source_content="fixture"
        )

    baseline_context = context()
    baseline = engine.analyze(ir, baseline_context)
    collector = PerformanceCollector(mode="diagnostic")
    observed_context = context()
    with activate_collector(collector):
        observed = engine.analyze(ir, observed_context)
    receipt = collector.finish()
    assert _signature(observed) == _signature(baseline)
    assert [finding.extracted_value for finding in observed] == ["/preserved"]
    assert observed_context.metadata == baseline_context.metadata
    assert receipt["phases"]["detector"]["count"] == 3  # creation, yield, exception
    assert receipt["phases"]["detector"]["failed"] == 1
    assert receipt["work"]["pass"]["partial"]["count"] == 1
    assert receipt["work"]["pass"]["partial"]["bytes"] == 7
    for status in ("completed", "failed", "cancelled", "not_started"):
        assert receipt["work"]["pass"][status] == {"count": 0, "bytes": 0}
    assert "work_bytes_unobserved" not in receipt["invalid_reasons"]
    serialized = json.dumps(receipt)
    for raw in (ir.file_url, _YieldThenFail.id, "private-exception-token", "/preserved"):
        assert raw not in serialized


def _virtual_fixture():
    analyzer = AssetAnalyzer(JSParser(tolerant=True), IRBuilder(), RuleEngine(RuleConfig()), DedupCache())
    content = 'const PRIVATE_VIRTUAL_CONTENT = "한글";'
    sourcemap = SourceMapInfo(
        url=None,
        content=None,
        is_inline=True,
        sources=["private-first.ts", "private-second.ts"],
        sources_content=[content, "const untouched = 1;"],
        mappings="",
    )
    return analyzer, sourcemap, content


@pytest.mark.parametrize("enabled", [False, True], ids=["off", "on"])
@pytest.mark.parametrize("error_type", [CancelledError, KeyboardInterrupt, SystemExit])
def test_virtual_source_nonlocal_exit_preserves_exception_and_accounts_work(
    monkeypatch, enabled, error_type
):
    analyzer, sourcemap, content = _virtual_fixture()
    native_error = error_type("PRIVATE_VIRTUAL_EXCEPTION")
    calls = []

    def abort(source_path, *_args, **_kwargs):
        calls.append(source_path)
        raise native_error

    monkeypatch.setattr(analyzer, "_analyze_one_virtual_source", abort)
    collector = PerformanceCollector(mode="diagnostic")
    incomplete_events = []
    with activate_collector(collector if enabled else None):
        with pytest.raises(error_type) as caught:
            analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=incomplete_events)
    assert caught.value is native_error
    assert calls == ["private-first.ts"]
    assert incomplete_events == []
    receipt = collector.finish()
    work = receipt["work"]["virtual_source"]
    status = "failed" if error_type is SystemExit else "cancelled"
    if enabled:
        expected = {"count": 1, "bytes": len(content.encode("utf-8", "surrogatepass"))}
        assert work["admitted"] == work[status] == expected
        for other in ("completed", "partial", "failed", "cancelled", "not_started"):
            if other != status:
                assert work[other] == {"count": None, "bytes": None}
        assert receipt["phases"]["virtual_source"][status] == 1
        assert "component_incomplete" in receipt["incomplete_codes"]
    else:
        assert all(row == {"count": None, "bytes": None} for row in work.values())
        assert receipt["phases"]["virtual_source"] is None
    assert receipt["active_span_count"] == 0
    serialized = json.dumps(receipt)
    for raw in ("private-first.ts", "private-second.ts", "PRIVATE_VIRTUAL_CONTENT", "PRIVATE_VIRTUAL_EXCEPTION"):
        assert raw not in serialized


@pytest.mark.parametrize("status", ["completed", "partial", "failed"])
def test_virtual_source_observation_preserves_existing_terminal_paths(monkeypatch, status):
    snapshots = []
    for enabled in (False, True):
        analyzer, sourcemap, content = _virtual_fixture()
        sourcemap.sources = sourcemap.sources[:1]
        sourcemap.sources_content = sourcemap.sources_content[:1]

        def analyze_one(*_args, incomplete_events, **_kwargs):
            if status == "failed":
                raise RuntimeError("PRIVATE_CONTAINED_EXCEPTION")
            if status == "partial":
                incomplete_events.append({"component": "virtual_source_ir", "reason": "partial"})
            return []

        monkeypatch.setattr(analyzer, "_analyze_one_virtual_source", analyze_one)
        collector = PerformanceCollector()
        events = []
        with activate_collector(collector if enabled else None):
            findings = analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=events)
        snapshots.append((findings, events))
        receipt = collector.finish()
        if enabled:
            expected = {"count": 1, "bytes": len(content.encode("utf-8", "surrogatepass"))}
            assert receipt["work"]["virtual_source"]["admitted"] == expected
            assert receipt["work"]["virtual_source"][status] == expected
            assert receipt["active_span_count"] == 0
        expected_codes = ["component_incomplete"] if enabled and status != "completed" else []
        assert receipt["incomplete_codes"] == expected_codes
        assert ("component_incomplete" in receipt["invalid_reasons"]) == bool(expected_codes)
    assert snapshots[0] == snapshots[1]


@pytest.mark.parametrize("failure_stage", ["work", "incomplete", "invalidate"])
def test_virtual_source_abort_observer_failure_keeps_native_exception(monkeypatch, failure_stage):
    analyzer, sourcemap, _content = _virtual_fixture()
    native_error = CancelledError("PRIVATE_ORIGINAL_CANCEL")
    collector = PerformanceCollector()
    original_work = collector.work
    original_incomplete = collector.incomplete
    failures = []

    def abort(*_args, **_kwargs):
        raise native_error

    def observed_work(kind, status, *args, **kwargs):
        if status == "cancelled" and failure_stage in ("work", "invalidate"):
            failures.append("work")
            raise RuntimeError("PRIVATE_WORK_OBSERVER_FAILURE")
        return original_work(kind, status, *args, **kwargs)

    def observed_incomplete(code):
        if failure_stage == "incomplete":
            failures.append("incomplete")
            raise RuntimeError("PRIVATE_INCOMPLETE_OBSERVER_FAILURE")
        return original_incomplete(code)

    def fail_invalidate(_code):
        failures.append("invalidate")
        raise RuntimeError("PRIVATE_INVALIDATE_OBSERVER_FAILURE")

    monkeypatch.setattr(analyzer, "_analyze_one_virtual_source", abort)
    monkeypatch.setattr(collector, "work", observed_work)
    monkeypatch.setattr(collector, "incomplete", observed_incomplete)
    if failure_stage == "invalidate":
        monkeypatch.setattr(collector, "invalidate", fail_invalidate)
    with activate_collector(collector):
        with pytest.raises(CancelledError) as caught:
            analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=[])
    assert caught.value is native_error
    assert failures == (["work", "invalidate"] if failure_stage == "invalidate" else [failure_stage])
    receipt = collector.finish()
    assert receipt["active_span_count"] == 0
    if failure_stage != "invalidate":
        assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert "PRIVATE_" not in json.dumps(receipt)


@pytest.mark.parametrize("seed_kind", ["below_cap", "at_cap", "capped", "duplicate"])
def test_virtual_source_partial_cap_and_duplicate_preserves_native_events(monkeypatch, seed_kind):
    snapshots = []
    for enabled in (False, True):
        analyzer, sourcemap, _content = _virtual_fixture()
        clean_content = "const CLEAN_VIRTUAL = 1;"
        sourcemap.sources.append("private-z-clean.ts")
        sourcemap.sources_content.append(clean_content)
        real_parse = analyzer.parser.parse
        calls = []

        def parse(content, *, _calls=calls, _clean=clean_content, _parse=real_parse, **kwargs):
            _calls.append(content)
            if content == _clean:
                return _parse(content, **kwargs)
            return SimpleNamespace(
                success=False, ast=None, partial=False, parser_used="fixture-parser",
                errors=["PRIVATE_PARSE_ERROR"],
            )

        monkeypatch.setattr(analyzer.parser, "parse", parse)
        failures = [
            {
                "component": "virtual_source_parser",
                "reason": "failed",
                "partial_results": True,
                "source_hash": asset_analyzer_module._virtual_source_hash(path, content),
                "backend": "fixture-parser",
                "error_count": 1,
                "capability_gaps": [],
            }
            for path, content in zip(sourcemap.sources[:2], sourcemap.sources_content[:2], strict=True)
        ]
        cap = asset_analyzer_module._MAX_VIRTUAL_SOURCE_EVENTS
        capped = {
            "component": "virtual_source", "reason": "diagnostic_cap",
            "partial_results": True, "event_cap": cap,
        }
        seed = [
            {"component": "virtual_source_fixture", "reason": "partial", "source_hash": str(index)}
            for index in range(cap - (seed_kind == "below_cap"))
        ]
        if seed_kind == "duplicate":
            seed = failures
            expected_events = seed
        elif seed_kind == "capped":
            seed = [*seed, capped]
            expected_events = seed
        else:
            expected_events = [*seed, *([failures[0]] if seed_kind == "below_cap" else []), capped]
        events = [dict(event) for event in seed]
        collector = PerformanceCollector()
        with activate_collector(collector if enabled else None):
            findings = analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=events)
        assert events == expected_events
        assert calls == sourcemap.sources_content
        assert findings == []
        snapshots.append((findings, events))
        receipt = collector.finish()
        work = receipt["work"]["virtual_source"]
        if enabled:
            partial_bytes = sum(
                len(content.encode("utf-8", "surrogatepass"))
                for content in sourcemap.sources_content[:2]
            )
            clean_bytes = len(clean_content.encode("utf-8", "surrogatepass"))
            assert work["admitted"] == {"count": 3, "bytes": partial_bytes + clean_bytes}
            assert work["partial"] == {"count": 2, "bytes": partial_bytes}
            assert work["completed"] == {"count": 1, "bytes": clean_bytes}
            for status in ("failed", "cancelled", "not_started"):
                assert work[status] == {"count": 0, "bytes": 0}
        else:
            assert all(row == {"count": None, "bytes": None} for row in work.values())
        assert receipt["incomplete_codes"] == (["component_incomplete"] if enabled else [])
        assert ("component_incomplete" in receipt["invalid_reasons"]) == enabled
        assert receipt["active_span_count"] == 0
        serialized = json.dumps(receipt)
        for raw in ("private-first.ts", "PRIVATE_PARSE_ERROR", "fixture-parser", "CLEAN_VIRTUAL"):
            assert raw not in serialized
    assert snapshots[0] == snapshots[1]


@pytest.mark.parametrize("error_type", [None, RuntimeError, CancelledError, KeyboardInterrupt, SystemExit])
def test_virtual_source_partial_observation_restores_enclosing_scope(monkeypatch, error_type):
    analyzer, sourcemap, _content = _virtual_fixture()
    sourcemap.sources = sourcemap.sources[:1]
    sourcemap.sources_content = sourcemap.sources_content[:1]
    observation = asset_analyzer_module._virtual_source_partial_observation
    outer = [False]
    native_error = error_type("PRIVATE_SCOPE_ERROR") if error_type else None
    calls = []

    def analyze_one(*_args, incomplete_events, **_kwargs):
        calls.append(observation.get())
        asset_analyzer_module._append_virtual_source_event(
            incomplete_events, {"component": "virtual_source_ir", "reason": "partial"}
        )
        if native_error is not None:
            raise native_error
        return []

    monkeypatch.setattr(analyzer, "_analyze_one_virtual_source", analyze_one)
    token = observation.set(outer)
    try:
        with activate_collector(PerformanceCollector()):
            if error_type in (CancelledError, KeyboardInterrupt, SystemExit):
                with pytest.raises(error_type) as caught:
                    analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=[])
                assert caught.value is native_error
            else:
                assert analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=[]) == []
        assert len(calls) == 1
        assert calls[0] is not outer
        assert calls[0] == [True]
        assert observation.get() is outer
        assert outer == [False]
    finally:
        observation.reset(token)


def _provenance_fixture(existing_count):
    analyzer, sourcemap, _content = _virtual_fixture()
    analyzer.rule_engine.register_defaults()
    source = 'fetch("/api/provenance-shared");'
    sourcemap.sources = ["private-first.ts"]
    sourcemap.sources_content = [source]
    with activate_collector(None):
        baseline = analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=[])
    parent = next(finding for finding in baseline if finding.extracted_value == "/api/provenance-shared")
    occurrence = parent.metadata["source_occurrences"][0]
    parent.metadata["source_occurrences"] = [
        {**occurrence, "file_url": f"private-seed-{index:03}.ts"}
        for index in range(existing_count)
    ]
    parent.metadata["source_occurrences_total"] = existing_count
    sourcemap.sources += ["private-second.ts", "private-z-clean.ts"]
    sourcemap.sources_content += [source + "\n", 'fetch("/api/provenance-clean");']
    return analyzer, sourcemap, parent


@pytest.mark.parametrize(
    ("seed_kind", "headroom", "partial_count"),
    [("empty", 2, 0), ("empty", 1, 1), ("empty", 0, 2), ("capped", 0, 2), ("duplicate", 0, 2)],
    ids=["below-boundary", "cross-boundary", "at-boundary", "event-cap", "duplicate-event"],
)
def test_virtual_source_provenance_terminal_follows_native_merge(
    seed_kind, headroom, partial_count
):
    snapshots = []
    cap = asset_analyzer_module._MAX_SOURCE_OCCURRENCES
    for enabled in (False, True):
        analyzer, sourcemap, parent = _provenance_fixture(cap - headroom)
        event = {
            "component": "virtual_source_provenance", "reason": "occurrence_cap",
            "partial_results": True, "source_hash": parent.evidence.file_hash,
            "occurrence_count": cap + 1, "occurrence_cap": cap,
        }
        seed = []
        if seed_kind == "duplicate":
            seed = [event]
        elif seed_kind == "capped":
            event_cap = asset_analyzer_module._MAX_VIRTUAL_SOURCE_EVENTS
            seed = [
                {"component": "virtual_source_fixture", "reason": "partial", "source_hash": str(index)}
                for index in range(event_cap)
            ] + [{
                "component": "virtual_source", "reason": "diagnostic_cap",
                "partial_results": True, "event_cap": event_cap,
            }]
        events = [dict(item) for item in seed]
        collector = PerformanceCollector()
        with activate_collector(collector if enabled else None):
            findings = analyzer._analyze_virtual_sources(
                sourcemap, True, [parent], incomplete_events=events
            )
        snapshots.append((_signature([parent, *findings]), events))
        assert not any(finding.extracted_value == "/api/provenance-shared" for finding in findings)
        assert any(finding.extracted_value == "/api/provenance-clean" for finding in findings)
        total = cap - headroom + 2
        assert parent.metadata["source_occurrences_total"] == total
        assert len(parent.metadata["source_occurrences"]) == cap
        assert bool(parent.metadata.get("source_occurrences_truncated")) == bool(partial_count)
        expected_events = seed if seed_kind == "capped" else (
            [{**event, "occurrence_count": total}] if partial_count else []
        )
        assert events == expected_events
        receipt = collector.finish()
        work = receipt["work"]["virtual_source"]
        if enabled:
            assert snapshots[0] == snapshots[1]
            sizes = [len(content.encode("utf-8", "surrogatepass")) for content in sourcemap.sources_content]
            partial_bytes = sum(sizes[2 - partial_count:2])
            assert work["admitted"] == {"count": 3, "bytes": sum(sizes)}
            assert work["completed"] == {"count": 3 - partial_count, "bytes": sum(sizes) - partial_bytes}
            assert work["partial"] == (
                {"count": partial_count, "bytes": partial_bytes}
                if partial_count else {"count": 0, "bytes": 0}
            )
            for status in ("failed", "cancelled", "not_started"):
                assert work[status] == {"count": 0, "bytes": 0}
        else:
            assert all(row == {"count": None, "bytes": None} for row in work.values())
        expected_codes = ["component_incomplete"] if enabled and partial_count else []
        assert receipt["incomplete_codes"] == expected_codes
        assert ("component_incomplete" in receipt["invalid_reasons"]) == bool(expected_codes)
        assert receipt["active_span_count"] == 0
        assert "private-" not in json.dumps(receipt)
        assert "/api/provenance" not in json.dumps(receipt)


class _ProvenanceMergeAbort(list):
    def __init__(self, error):
        super().__init__()
        self.error = error

    def __iter__(self):
        raise self.error


@pytest.mark.parametrize("error_type", [RuntimeError, CancelledError, KeyboardInterrupt, SystemExit])
def test_virtual_source_provenance_terminal_preserves_merge_exception(error_type):
    native_error = error_type("PRIVATE_PROVENANCE_MERGE_ERROR")
    for enabled in (False, True):
        analyzer, sourcemap, parent = _provenance_fixture(1)
        parent.metadata["source_occurrences"] = _ProvenanceMergeAbort(native_error)
        collector = PerformanceCollector()
        events = []
        with activate_collector(collector if enabled else None):
            with pytest.raises(error_type) as caught:
                analyzer._analyze_virtual_sources(sourcemap, True, [parent], incomplete_events=events)
        assert caught.value is native_error
        assert events == []
        assert asset_analyzer_module._virtual_source_partial_observation.get() is None
        receipt = collector.finish()
        work = receipt["work"]["virtual_source"]
        if enabled:
            status = "cancelled" if error_type in (CancelledError, KeyboardInterrupt) else "failed"
            expected = {"count": 1, "bytes": len(sourcemap.sources_content[0].encode("utf-8"))}
            assert work["admitted"] == work[status] == expected
            assert work["completed"] == {"count": None, "bytes": None}
            assert work["partial"] == {"count": None, "bytes": None}
            assert receipt["phases"]["virtual_source"]["completed"] == 1
            assert "component_incomplete" in receipt["incomplete_codes"]
        else:
            assert all(row == {"count": None, "bytes": None} for row in work.values())
        assert receipt["active_span_count"] == 0
        assert "PRIVATE_PROVENANCE" not in json.dumps(receipt)


@pytest.mark.parametrize("source_kind", ["populated", "empty", "absent"])
def test_virtual_source_work_closure_records_only_known_zeroes(monkeypatch, source_kind):
    snapshots = []
    for enabled in (False, True):
        analyzer, sourcemap, _content = _virtual_fixture()
        if source_kind == "empty":
            sourcemap.sources = []
            sourcemap.sources_content = []
        elif source_kind == "absent":
            sourcemap = None
        monkeypatch.setattr(analyzer, "_analyze_one_virtual_source", lambda *_args, **_kwargs: [])
        collector = PerformanceCollector(mode="diagnostic")
        events = []
        with activate_collector(collector if enabled else None):
            findings = analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=events)
        snapshots.append((findings, events))
        receipt = collector.finish()
        group = receipt["work"]["virtual_source"]
        if enabled:
            count = 2 if source_kind == "populated" else 0
            byte_count = (
                sum(len(value.encode("utf-8", "surrogatepass")) for value in sourcemap.sources_content)
                if count else 0
            )
            assert group["admitted"] == group["completed"] == {"count": count, "bytes": byte_count}
            assert all(
                group[status] == {"count": 0, "bytes": 0}
                for status in ("partial", "failed", "cancelled", "not_started")
            )
        else:
            assert all(row == {"count": None, "bytes": None} for row in group.values())
        for kind in ("asset", "pass"):
            assert all(row == {"count": None, "bytes": None} for row in receipt["work"][kind].values())
        assert receipt["valid"] is False
        assert "PRIVATE_" not in json.dumps(receipt)
    assert snapshots[0] == snapshots[1] == ([], [])


@pytest.mark.parametrize("sequence", ["failure_first", "failure_last", "nested_failure"])
def test_virtual_source_work_closure_keeps_extraction_failure_unknown(monkeypatch, sequence):
    original_extract = asset_analyzer_module.SourceMapResolver.get_original_sources
    failed_map = object()

    def extract(resolver, sourcemap):
        if sourcemap is failed_map:
            raise ValueError("PRIVATE_EXTRACTION_FAILURE")
        return original_extract(resolver, sourcemap)

    monkeypatch.setattr(asset_analyzer_module.SourceMapResolver, "get_original_sources", extract)
    snapshots = []
    for enabled in (False, True):
        analyzer, sourcemap, _content = _virtual_fixture()
        collector = PerformanceCollector()
        events = []
        nested_called = False

        def analyze_one(*_args, analyzer=analyzer, events=events, **_kwargs):
            nonlocal nested_called
            if sequence == "nested_failure" and not nested_called:
                nested_called = True
                assert analyzer._analyze_virtual_sources(
                    failed_map, True, incomplete_events=events
                ) == []
            return []

        monkeypatch.setattr(analyzer, "_analyze_one_virtual_source", analyze_one)
        with activate_collector(collector if enabled else None):
            if sequence == "failure_first":
                assert analyzer._analyze_virtual_sources(failed_map, True, incomplete_events=events) == []
            assert analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=events) == []
            if sequence == "failure_last":
                assert analyzer._analyze_virtual_sources(failed_map, True, incomplete_events=events) == []
        snapshots.append(events)
        receipt = collector.finish()
        group = receipt["work"]["virtual_source"]
        assert group["failed"] == group["cancelled"] == group["not_started"] == {
            "count": None, "bytes": None,
        }
        assert "work_unobserved" in receipt["invalid_reasons"]
        assert "PRIVATE_EXTRACTION_FAILURE" not in json.dumps(receipt)
        if enabled:
            assert group["admitted"]["count"] == 2
        else:
            assert all(row == {"count": None, "bytes": None} for row in group.values())
    assert snapshots[0] == snapshots[1]
    assert snapshots[0][0]["reason"] == "source_extraction_failed"


def test_virtual_source_work_closure_missing_sink_keeps_terminal_unknown(monkeypatch):
    analyzer, sourcemap, _content = _virtual_fixture()
    monkeypatch.setattr(analyzer, "_analyze_one_virtual_source", lambda *_args, **_kwargs: [])
    collector = PerformanceCollector()
    with activate_collector(collector):
        assert analyzer._analyze_virtual_sources(sourcemap, True) == []
        assert analyzer._analyze_virtual_sources(None, True) == []
    receipt = collector.finish()
    group = receipt["work"]["virtual_source"]
    assert group["admitted"]["count"] == 2
    assert group["completed"] == {"count": None, "bytes": None}
    assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert "work_unobserved" in receipt["invalid_reasons"]


@pytest.mark.parametrize("error_type", [CancelledError, SystemExit])
def test_virtual_source_work_closure_abort_survives_later_empty_completion(monkeypatch, error_type):
    analyzer, sourcemap, content = _virtual_fixture()
    native_error = error_type("PRIVATE_WORK_CLOSURE_ABORT")

    def abort(*_args, **_kwargs):
        raise native_error

    monkeypatch.setattr(analyzer, "_analyze_one_virtual_source", abort)
    collector = PerformanceCollector()
    with activate_collector(collector):
        with pytest.raises(error_type) as caught:
            analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=[])
        assert caught.value is native_error
        assert analyzer._analyze_virtual_sources(None, True, incomplete_events=[]) == []
    receipt = collector.finish()
    group = receipt["work"]["virtual_source"]
    status = "cancelled" if error_type is CancelledError else "failed"
    assert group["admitted"] == group[status] == {
        "count": 1, "bytes": len(content.encode("utf-8", "surrogatepass")),
    }
    assert group["completed"] == group["not_started"] == {"count": None, "bytes": None}
    assert "work_unobserved" in receipt["invalid_reasons"]
    assert "component_incomplete" in receipt["incomplete_codes"]
    assert "PRIVATE_WORK_CLOSURE_ABORT" not in json.dumps(receipt)


def test_virtual_source_work_closure_nested_and_sequential_success_preserve_totals(monkeypatch):
    analyzer, sourcemap, _content = _virtual_fixture()
    nested_called = False

    def analyze_one(*_args, **_kwargs):
        nonlocal nested_called
        if not nested_called:
            nested_called = True
            assert analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=[]) == []
        return []

    monkeypatch.setattr(analyzer, "_analyze_one_virtual_source", analyze_one)
    collector = PerformanceCollector()
    with activate_collector(collector):
        for _ in range(2):
            assert analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=[]) == []
    group = collector.finish()["work"]["virtual_source"]
    byte_count = sum(len(value.encode("utf-8", "surrogatepass")) for value in sourcemap.sources_content)
    assert group["admitted"] == group["completed"] == {"count": 6, "bytes": byte_count * 3}
    assert all(
        group[status] == {"count": 0, "bytes": 0}
        for status in ("partial", "failed", "cancelled", "not_started")
    )


def _standalone_work_asset(content=b"PRIVATE_STANDALONE", *, partial=False):
    return SimpleNamespace(content=content, parse_success=not partial, parse_errors=[])


@pytest.mark.parametrize(
    "content", [b"PRIVATE_STANDALONE", b"", None], ids=["bytes", "empty-bytes", "unknown-bytes"]
)
@pytest.mark.parametrize("partial", [False, True], ids=["complete", "partial"])
def test_standalone_asset_work_closure_preserves_known_and_unknown_bytes(content, partial):
    native_result = object()

    @asset_analyzer_module._measure_standalone_work
    def analyze(_self, asset, _mapper, _sourcemap):
        assert asset.content is content
        return native_result

    for enabled in (False, True):
        asset = _standalone_work_asset(content, partial=partial)
        collector = PerformanceCollector(mode="diagnostic")
        with activate_collector(collector if enabled else None):
            assert analyze(None, asset, None, None) is native_result
        receipt = collector.finish()
        group = receipt["work"]["asset"]
        if enabled:
            status = "partial" if partial else "completed"
            expected = {"count": 1, "bytes": len(content) if isinstance(content, bytes) else None}
            assert group["admitted"] == group[status] == expected
            for other in ("completed", "partial", "failed", "cancelled", "not_started"):
                if other != status:
                    assert group[other] == {"count": 0, "bytes": 0}
        else:
            assert all(row == {"count": None, "bytes": None} for row in group.values())
        assert receipt["incomplete_codes"] == (["component_incomplete"] if enabled and partial else [])
        assert ("work_bytes_unobserved" in receipt["invalid_reasons"]) == (
            enabled and content is None
        )
        for kind in ("pass", "virtual_source"):
            assert all(row == {"count": None, "bytes": None} for row in receipt["work"][kind].values())
        assert receipt["valid"] is False
        assert "PRIVATE_STANDALONE" not in json.dumps(receipt)


@pytest.mark.parametrize("error_type", [RuntimeError, CancelledError])
def test_standalone_asset_work_closure_abort_survives_later_completion(error_type):
    native_error = error_type("PRIVATE_STANDALONE_ABORT")
    native_result = object()
    failed_asset = _standalone_work_asset()
    completed_asset = _standalone_work_asset(b"complete")

    @asset_analyzer_module._measure_standalone_work
    def analyze(_self, asset, _mapper, _sourcemap):
        if asset is failed_asset:
            raise native_error
        return native_result

    for enabled in (False, True):
        collector = PerformanceCollector()
        with activate_collector(collector if enabled else None):
            with pytest.raises(error_type) as caught:
                analyze(None, failed_asset, None, None)
            assert caught.value is native_error
            assert analyze(None, completed_asset, None, None) is native_result
        receipt = collector.finish()
        group = receipt["work"]["asset"]
        if enabled:
            status = "cancelled" if error_type is CancelledError else "failed"
            assert group["admitted"] == {
                "count": 2, "bytes": len(failed_asset.content) + len(completed_asset.content),
            }
            assert group[status] == {"count": 1, "bytes": len(failed_asset.content)}
            assert group["completed"] == {"count": 1, "bytes": len(completed_asset.content)}
            assert group["partial"] == group["not_started"] == {"count": None, "bytes": None}
            assert "component_incomplete" in receipt["incomplete_codes"]
        else:
            assert all(row == {"count": None, "bytes": None} for row in group.values())
        assert "work_unobserved" in receipt["invalid_reasons"]
        assert "PRIVATE_STANDALONE_ABORT" not in json.dumps(receipt)


def test_standalone_asset_work_closure_pre_admission_failure_is_not_empty():
    native_error = RuntimeError("PRIVATE_CONTENT_ACCESS")

    class UnreadableAsset:
        @property
        def content(self):
            raise native_error

    @asset_analyzer_module._measure_standalone_work
    def analyze(_self, asset, _mapper, _sourcemap):
        return asset.content

    collector = PerformanceCollector()
    completed_asset = _standalone_work_asset(b"complete")
    with activate_collector(collector):
        with pytest.raises(RuntimeError) as caught:
            analyze(None, UnreadableAsset(), None, None)
        assert caught.value is native_error
        assert analyze(None, completed_asset, None, None) is completed_asset.content
    receipt = collector.finish()
    group = receipt["work"]["asset"]
    assert group["admitted"] == group["completed"] == {"count": 1, "bytes": 8}
    assert group["failed"] == group["not_started"] == {"count": None, "bytes": None}
    assert "work_unobserved" in receipt["invalid_reasons"]
    assert "PRIVATE_CONTENT_ACCESS" not in json.dumps(receipt)


def test_standalone_asset_work_closure_nested_virtual_and_sequential_totals(monkeypatch):
    analyzer, sourcemap, _content = _virtual_fixture()
    monkeypatch.setattr(analyzer, "_analyze_one_virtual_source", lambda *_args, **_kwargs: [])
    outer_asset = _standalone_work_asset(b"outer")
    inner_asset = _standalone_work_asset(b"inner")
    native_result = object()

    @asset_analyzer_module._measure_standalone_work
    def analyze(_self, asset, _mapper, _sourcemap):
        if asset is outer_asset:
            assert analyze(None, inner_asset, None, None) is native_result
            assert analyzer._analyze_virtual_sources(sourcemap, True, incomplete_events=[]) == []
        return native_result

    for enabled in (False, True):
        collector = PerformanceCollector()
        with activate_collector(collector if enabled else None):
            for _ in range(2):
                assert analyze(None, outer_asset, None, None) is native_result
        receipt = collector.finish()
        if enabled:
            for kind, byte_count in (
                ("asset", 2 * (len(outer_asset.content) + len(inner_asset.content))),
                ("virtual_source", 2 * sum(len(value.encode("utf-8")) for value in sourcemap.sources_content)),
            ):
                group = receipt["work"][kind]
                assert group["admitted"] == group["completed"] == {"count": 4, "bytes": byte_count}
                for status in ("partial", "failed", "cancelled", "not_started"):
                    assert group[status] == {"count": 0, "bytes": 0}
        else:
            assert all(
                row == {"count": None, "bytes": None}
                for group in receipt["work"].values() for row in group.values()
            )
        assert all(row == {"count": None, "bytes": None} for row in receipt["work"]["pass"].values())
        assert receipt["valid"] is False


@pytest.mark.parametrize("mode", ["uninvoked", "unscoped"])
def test_standalone_asset_work_closure_does_not_close_unobserved_producers(mode):
    @asset_analyzer_module._measure_standalone_work
    def analyze(_self, asset, _mapper, _sourcemap):
        return asset

    collector = PerformanceCollector()
    if mode == "unscoped":
        collector.work("asset", "admitted", bytes_count=5)
        with activate_collector(collector):
            asset = _standalone_work_asset(b"asset")
            assert analyze(None, asset, None, None) is asset
    receipt = collector.finish()
    group = receipt["work"]["asset"]
    if mode == "unscoped":
        assert group["admitted"] == {"count": 2, "bytes": 10}
        assert group["completed"] == {"count": 1, "bytes": 5}
        assert group["partial"] == group["not_started"] == {"count": None, "bytes": None}
    else:
        assert all(row == {"count": None, "bytes": None} for row in group.values())
    assert "work_unobserved" in receipt["invalid_reasons"]


def test_standalone_asset_work_closure_inner_completion_keeps_outer_active():
    collector = PerformanceCollector()
    outer_asset = _standalone_work_asset(b"outer")
    inner_asset = _standalone_work_asset(b"inner")
    snapshots = []

    @asset_analyzer_module._measure_standalone_work
    def analyze(_self, asset, _mapper, _sourcemap):
        if asset is outer_asset:
            analyze(None, inner_asset, None, None)
            snapshots.append(collector.finish())
        return asset

    with activate_collector(collector):
        assert analyze(None, outer_asset, None, None) is outer_asset
    assert collector.finish() == snapshots[0]
    group = snapshots[0]["work"]["asset"]
    assert group["admitted"] == {"count": 2, "bytes": 10}
    assert group["completed"] == {"count": 1, "bytes": 5}
    assert group["partial"] == group["not_started"] == {"count": None, "bytes": None}
    assert "work_unobserved" in snapshots[0]["invalid_reasons"]


class _ObservedPassRule(BaseRule):
    id = "private-pass-rule"
    category = Category.ENDPOINT
    mode = "complete"

    def match(self, ir, context):
        if self.mode == "creation_error":
            raise RuntimeError("PRIVATE_MATCHER_CREATION")
        if self.mode == "empty":
            return iter(())

        def results():
            if self.mode == "conversion_error":
                yield self.result("/discarded")
            yield self.result("/preserved")
            if self.mode == "iteration_error":
                raise RuntimeError("PRIVATE_MATCHER_ITERATION")

        return results()

    def to_finding(self, result, context):
        if self.mode == "conversion_error" and result.extracted_value == "/discarded":
            raise RuntimeError("PRIVATE_RESULT_CONVERSION")
        return super().to_finding(result, context)

    def result(self, value):
        return RuleResult(
            rule_id=self.id, category=self.category, severity=Severity.INFO,
            confidence=Confidence.HIGH, title="fixed fixture", description="fixed fixture",
            extracted_value=value, value_type="url", line=1, column=0,
        )


def _pass_fixture(rule=None):
    engine = RuleEngine(RuleConfig(enabled_categories=["endpoint"]))
    if rule is not None:
        engine.register(rule)
    ir = IntermediateRepresentation(file_url="file:///private-pass.js", file_hash="fixture")
    context = AnalysisContext(file_url=ir.file_url, file_hash=ir.file_hash, source_content="fixture")
    return engine, ir, context


@pytest.mark.parametrize(
    "mode", ["complete", "empty", "creation_error", "iteration_error", "conversion_error"]
)
def test_rule_pass_work_closure_preserves_native_outcomes_and_input_bytes(mode):
    snapshots = []
    for enabled in (False, True):
        rule = _ObservedPassRule()
        rule.mode = mode
        engine, ir, context = _pass_fixture(rule)
        collector = PerformanceCollector(mode="diagnostic")
        with activate_collector(collector if enabled else None):
            findings = engine.analyze(ir, context)
        snapshots.append((_signature(findings), context.metadata))
        receipt = collector.finish()
        group = receipt["work"]["pass"]
        if enabled:
            status = (
                "failed" if mode == "creation_error"
                else "partial" if mode in ("iteration_error", "conversion_error")
                else "completed"
            )
            assert group["admitted"] == group[status] == {"count": 1, "bytes": 7}
            for other in ("completed", "partial", "failed", "cancelled", "not_started"):
                if other != status:
                    assert group[other] == {"count": 0, "bytes": 0}
            assert "work_bytes_unobserved" not in receipt["invalid_reasons"]
            expected_code = (
                "rule_execution_error" if mode == "creation_error"
                else "component_incomplete" if status == "partial"
                else None
            )
            assert receipt["incomplete_codes"] == ([expected_code] if expected_code else [])
        else:
            assert all(row == {"count": None, "bytes": None} for row in group.values())
        expected_values = [] if mode in ("creation_error", "empty") else ["/preserved"]
        assert [finding.extracted_value for finding in findings] == expected_values
        assert receipt["active_span_count"] == 0
        assert receipt["valid"] is False
        for private in ("private-pass", "PRIVATE_", "/preserved", "/discarded"):
            assert private not in json.dumps(receipt)
    assert snapshots[0] == snapshots[1]


@pytest.mark.parametrize("mode", ["no_rules", "disabled", "category_filtered"])
def test_rule_pass_work_closure_observes_empty_eligible_set(monkeypatch, mode):
    calls = []

    def unexpected_measurement(source):
        calls.append(source)
        raise AssertionError("ineligible rules must not measure source bytes")

    monkeypatch.setattr(rule_engine_module, "_pass_input_bytes", unexpected_measurement, raising=False)
    for enabled in (False, True):
        engine, ir, context = _pass_fixture()
        if mode != "no_rules":
            engine.register(SimpleNamespace(
                enabled=mode != "disabled",
                category=Category.DOMAIN if mode == "category_filtered" else Category.ENDPOINT,
            ))
        collector = PerformanceCollector()
        with activate_collector(collector if enabled else None):
            assert engine.analyze(ir, context) == []
        receipt = collector.finish()
        value = 0 if enabled else None
        assert all(
            row == {"count": value, "bytes": value} for row in receipt["work"]["pass"].values()
        )
        assert context.metadata.get("analysis_incomplete", []) == []
        assert receipt["phases"]["detector"] is None
        assert calls == []
        assert "work_bytes_unobserved" not in receipt["invalid_reasons"]


def _aborted_pass_fixture(stage, native_error):
    class AbortedRule(_ObservedPassRule):
        def match(self, ir, context):
            if stage == "creation":
                raise native_error

            def results():
                yield self.result("/preserved")
                if stage == "iteration":
                    raise native_error

            return results()

        def to_finding(self, result, context):
            if stage == "conversion":
                raise native_error
            return super().to_finding(result, context)

    return _pass_fixture(AbortedRule())


@pytest.mark.parametrize("stage", ["creation", "iteration", "conversion"])
@pytest.mark.parametrize("error_type", [CancelledError, KeyboardInterrupt, SystemExit, BaseException])
def test_rule_pass_work_closure_abort_records_terminal_after_later_success(stage, error_type):
    native_error = error_type("PRIVATE_PASS_ABORT")
    status = "cancelled" if error_type in (CancelledError, KeyboardInterrupt) else "failed"
    for enabled in (False, True):
        engine, ir, context = _aborted_pass_fixture(stage, native_error)
        following, _, following_context = _pass_fixture(_ObservedPassRule())
        collector = PerformanceCollector()
        with activate_collector(collector if enabled else None):
            with pytest.raises(error_type) as caught:
                engine.analyze(ir, context)
            assert caught.value is native_error
            assert len(following.analyze(ir, following_context)) == 1
        receipt = collector.finish()
        group = receipt["work"]["pass"]
        if enabled:
            assert group["admitted"] == {"count": 2, "bytes": 14}
            assert group["completed"] == group[status] == {"count": 1, "bytes": 7}
            for other in ("partial", "failed", "cancelled", "not_started"):
                if other != status:
                    assert group[other] == {"count": None, "bytes": None}
            assert receipt["incomplete_codes"] == ["component_incomplete"]
        else:
            assert all(row == {"count": None, "bytes": None} for row in group.values())
            assert receipt["incomplete_codes"] == []
        assert context.metadata.get("analysis_incomplete", []) == []
        assert receipt["active_span_count"] == 0
        assert "work_unobserved" in receipt["invalid_reasons"]
        assert "PRIVATE_PASS_ABORT" not in json.dumps(receipt)

@pytest.mark.parametrize("stage", ["creation", "iteration", "conversion"])
@pytest.mark.parametrize("failure_stage", ["work", "incomplete", "invalidate"])
def test_rule_pass_abort_observer_failure_preserves_native_exception(
    monkeypatch, stage, failure_stage,
):
    native_error = CancelledError("PRIVATE_ORIGINAL_PASS_CANCEL")
    engine, ir, context = _aborted_pass_fixture(stage, native_error)
    collector = PerformanceCollector()
    original_work = collector.work
    original_incomplete = collector.incomplete
    failures = []

    def observed_work(kind, status, *args, **kwargs):
        if kind == "pass" and status == "cancelled":
            failures.append("terminal")
            if failure_stage in ("work", "invalidate"):
                raise KeyboardInterrupt("PRIVATE_WORK_OBSERVER_FAILURE")
        return original_work(kind, status, *args, **kwargs)

    def observed_incomplete(code):
        if failure_stage == "incomplete":
            failures.append("incomplete")
            raise SystemExit("PRIVATE_INCOMPLETE_OBSERVER_FAILURE")
        return original_incomplete(code)

    def fail_invalidate(_code):
        failures.append("invalidate")
        raise BaseException("PRIVATE_INVALIDATE_OBSERVER_FAILURE")

    monkeypatch.setattr(collector, "work", observed_work)
    monkeypatch.setattr(collector, "incomplete", observed_incomplete)
    if failure_stage == "invalidate":
        monkeypatch.setattr(collector, "invalidate", fail_invalidate)
    with activate_collector(collector):
        with pytest.raises(CancelledError) as caught:
            engine.analyze(ir, context)
    assert caught.value is native_error
    expected = ["terminal"] + ([] if failure_stage == "work" else [failure_stage])
    assert failures == expected
    receipt = collector.finish()
    group = receipt["work"]["pass"]
    assert group["admitted"] == {"count": 1, "bytes": 7}
    expected_count = 1 if failure_stage == "incomplete" else None
    assert group["cancelled"] == {"count": expected_count, "bytes": 7 if expected_count else None}
    assert all(
        group[status] == {"count": None, "bytes": None}
        for status in ("completed", "partial", "failed", "not_started")
    )
    if failure_stage != "invalidate":
        assert "incomplete_instrumentation" in receipt["invalid_reasons"]
    assert receipt["active_span_count"] == 0
    assert receipt["valid"] is False
    assert "PRIVATE_" not in json.dumps(receipt)


@pytest.mark.parametrize("stage", ["preparation", "eligibility", "admission"])
def test_rule_pass_abort_before_admission_has_no_terminal(monkeypatch, stage):
    native_error = CancelledError("PRIVATE_BEFORE_PASS_ADMISSION")
    engine, ir, context = _pass_fixture(_ObservedPassRule())
    collector = PerformanceCollector()

    class BrokenMetadata(dict):
        def setdefault(self, *_args):
            raise native_error

    class BrokenEligibility:
        @property
        def enabled(self):
            raise native_error

    def fail_admission(*_args, **_kwargs):
        raise native_error

    if stage == "preparation":
        engine._custom_rule_load_events = [{"reason": "fixture"}]
        context.metadata = BrokenMetadata()
    elif stage == "eligibility":
        engine.rules = [BrokenEligibility()]
    else:
        monkeypatch.setattr(collector, "work", fail_admission)
    with activate_collector(collector):
        with pytest.raises(CancelledError) as caught:
            engine.analyze(ir, context)
    assert caught.value is native_error
    receipt = collector.finish()
    assert all(
        row == {"count": None, "bytes": None} for row in receipt["work"]["pass"].values()
    )
    assert receipt["incomplete_codes"] == []
    assert receipt["active_span_count"] == 0


def test_rule_pass_abort_nested_passes_each_record_one_terminal():
    native_error = CancelledError("PRIVATE_NESTED_PASS_CANCEL")
    inner, ir, inner_context = _aborted_pass_fixture("creation", native_error)

    class NestedRule(_ObservedPassRule):
        def match(self, ir, context):
            return inner.analyze(ir, inner_context)

    outer, _, outer_context = _pass_fixture(NestedRule())
    collector = PerformanceCollector()
    with activate_collector(collector):
        with collector._work_scope("asset") as parent_complete:
            collector.work("asset", "admitted", bytes_count=4)
            with pytest.raises(CancelledError) as caught:
                outer.analyze(ir, outer_context)
            assert caught.value is native_error
            collector.work("asset", "completed", bytes_count=4)
            parent_complete()
    receipt = collector.finish()
    group = receipt["work"]["pass"]
    assert group["admitted"] == group["cancelled"] == {"count": 2, "bytes": 14}
    for status in ("completed", "partial", "failed", "not_started"):
        assert group[status] == {"count": None, "bytes": None}
    asset = receipt["work"]["asset"]
    assert asset["admitted"] == asset["completed"] == {"count": 1, "bytes": 4}
    for status in ("partial", "failed", "cancelled", "not_started"):
        assert asset[status] == {"count": 0, "bytes": 0}
    assert receipt["incomplete_codes"] == ["component_incomplete"]
    assert receipt["active_span_count"] == 0
    assert "PRIVATE_" not in json.dumps(receipt)


@pytest.mark.parametrize("parent_kind", ["asset", "virtual_source"])
def test_rule_pass_work_closure_nested_calls_restore_enclosing_observation(parent_kind):
    inner_rule = _ObservedPassRule()
    inner_rule.mode = "empty"
    inner, ir, inner_context = _pass_fixture(inner_rule)

    class NestedRule(_ObservedPassRule):
        def match(self, ir, context):
            assert inner.analyze(ir, inner_context) == []
            return super().match(ir, context)

    outer, _, outer_context = _pass_fixture(NestedRule())
    collector = PerformanceCollector()
    with activate_collector(collector):
        with collector._work_scope(parent_kind) as parent_complete:
            collector.work(parent_kind, "admitted", bytes_count=4)
            for _ in range(2):
                assert len(outer.analyze(ir, outer_context)) == 1
            collector.work(parent_kind, "completed", bytes_count=4)
            parent_complete()
    receipt = collector.finish()
    for kind, expected in (
        ("pass", {"count": 4, "bytes": 28}),
        (parent_kind, {"count": 1, "bytes": 4}),
    ):
        group = receipt["work"][kind]
        assert group["admitted"] == group["completed"] == expected
        for status in ("partial", "failed", "cancelled", "not_started"):
            assert group[status] == {"count": 0, "bytes": 0}
    assert "work_bytes_unobserved" not in receipt["invalid_reasons"]


def test_rule_pass_work_closure_waits_until_iterator_exhaustion():
    collector = PerformanceCollector()
    snapshots = []

    class InspectingRule(_ObservedPassRule):
        def match(self, ir, context):
            yield self.result("/preserved")
            snapshots.append(collector.finish())

    engine, ir, context = _pass_fixture(InspectingRule())
    with activate_collector(collector):
        assert len(engine.analyze(ir, context)) == 1
    assert collector.finish() == snapshots[0]
    group = snapshots[0]["work"]["pass"]
    assert group["admitted"] == {"count": 1, "bytes": 7}
    assert all(
        group[status] == {"count": None, "bytes": None}
        for status in ("completed", "partial", "failed", "cancelled", "not_started")
    )
    assert "work_unobserved" in snapshots[0]["invalid_reasons"]


def test_rule_pass_work_closure_does_not_close_unscoped_work():
    engine, ir, context = _pass_fixture(_ObservedPassRule())
    collector = PerformanceCollector()
    collector.work("pass", "admitted", bytes_count=None)
    with activate_collector(collector):
        assert len(engine.analyze(ir, context)) == 1
    group = collector.finish()["work"]["pass"]
    assert group["admitted"] == {"count": 2, "bytes": None}
    assert group["completed"] == {"count": 1, "bytes": 7}
    assert group["failed"] == group["not_started"] == {"count": None, "bytes": None}


def test_rule_pass_work_closure_ends_before_postprocessing_failure(monkeypatch):
    native_error = RuntimeError("PRIVATE_POSTPROCESSING_FAILURE")
    engine, ir, context = _pass_fixture(_ObservedPassRule())

    def abort(_findings):
        raise native_error

    monkeypatch.setattr(engine, "_collapse_overlapping_route_findings", abort)
    for enabled in (False, True):
        collector = PerformanceCollector()
        with activate_collector(collector if enabled else None):
            with pytest.raises(RuntimeError) as caught:
                engine.analyze(ir, context)
        assert caught.value is native_error
        group = collector.finish()["work"]["pass"]
        if enabled:
            assert group["admitted"] == group["completed"] == {"count": 1, "bytes": 7}
            for status in ("partial", "failed", "cancelled", "not_started"):
                assert group[status] == {"count": 0, "bytes": 0}
        else:
            assert all(row == {"count": None, "bytes": None} for row in group.values())

@pytest.mark.parametrize("source", ["", "ascii", "한글😀", "\ud800"])
def test_rule_pass_input_bytes_measures_unchanged_source_once_per_call(monkeypatch, source):
    original_measurement = getattr(rule_engine_module, "_pass_input_bytes", None)
    calls = []

    def measured_source(value):
        calls.append(value)
        if original_measurement is None:
            return len(str.encode(value, "utf-8", "surrogatepass"))
        return original_measurement(value)

    monkeypatch.setattr(rule_engine_module, "_pass_input_bytes", measured_source, raising=False)
    byte_count = len(source.encode("utf-8", "surrogatepass"))
    for enabled in (False, True):
        calls.clear()
        rule = _ObservedPassRule()
        rule.mode = "empty"
        engine, ir, context = _pass_fixture(rule)
        engine.register(rule)
        context.source_content = source
        collector = PerformanceCollector()
        with activate_collector(collector if enabled else None):
            for _ in range(2):
                assert engine.analyze(ir, context) == []
        receipt = collector.finish()
        group = receipt["work"]["pass"]
        if enabled:
            assert calls == [source, source]
            assert group["admitted"] == group["completed"] == {
                "count": 4, "bytes": byte_count * 4,
            }
            for status in ("partial", "failed", "cancelled", "not_started"):
                assert group[status] == {"count": 0, "bytes": 0}
            assert "work_bytes_unobserved" not in receipt["invalid_reasons"]
        else:
            assert calls == []
            assert all(row == {"count": None, "bytes": None} for row in group.values())


@pytest.mark.parametrize("initial_source", [None, "a"])
def test_rule_pass_input_bytes_reobserves_changed_input_and_binds_terminal(initial_source):
    class ReplacingRule(_ObservedPassRule):
        def match(self, ir, context):
            context.source_content = "한"
            return iter(())

    engine, ir, context = _pass_fixture(ReplacingRule())
    empty = _ObservedPassRule()
    empty.mode = "empty"
    engine.register(empty)
    context.source_content = initial_source
    collector = PerformanceCollector()
    with activate_collector(collector):
        assert engine.analyze(ir, context) == []
    receipt = collector.finish()
    expected_bytes = None if initial_source is None else 4
    group = receipt["work"]["pass"]
    assert group["admitted"] == group["completed"] == {"count": 2, "bytes": expected_bytes}
    assert ("work_bytes_unobserved" in receipt["invalid_reasons"]) == (initial_source is None)
    assert context.source_content == "한"


@pytest.mark.parametrize("source", [None, b"PRIVATE_NON_TEXT", object()])
def test_rule_pass_input_bytes_unobservable_input_stays_unknown(source):
    empty = _ObservedPassRule()
    empty.mode = "empty"
    engine, ir, context = _pass_fixture(empty)
    context.source_content = source
    collector = PerformanceCollector()
    with activate_collector(collector):
        assert engine.analyze(ir, context) == []
    receipt = collector.finish()
    assert receipt["work"]["pass"]["admitted"] == receipt["work"]["pass"]["completed"] == {
        "count": 1, "bytes": None,
    }
    assert "work_bytes_unobserved" in receipt["invalid_reasons"]
    assert receipt["valid"] is False
    assert "PRIVATE_" not in json.dumps(receipt)


@pytest.mark.parametrize("error_type", [RuntimeError, MemoryError])
@pytest.mark.parametrize("invalidate_fails", [False, True])
def test_rule_pass_input_bytes_observer_failure_preserves_native_result(
    monkeypatch, error_type, invalidate_fails,
):
    calls = []

    def failed_measurement(source):
        calls.append(source)
        raise error_type("PRIVATE_INPUT_BYTES_OBSERVER_FAILURE")

    def failed_invalidation(_code):
        raise BaseException("PRIVATE_INPUT_BYTES_INVALIDATE_FAILURE")

    monkeypatch.setattr(rule_engine_module, "_pass_input_bytes", failed_measurement, raising=False)
    for enabled in (False, True):
        calls.clear()
        empty = _ObservedPassRule()
        empty.mode = "empty"
        engine, ir, context = _pass_fixture(empty)
        engine.register(empty)
        collector = PerformanceCollector()
        if invalidate_fails:
            monkeypatch.setattr(collector, "invalidate", failed_invalidation)
        with activate_collector(collector if enabled else None):
            assert engine.analyze(ir, context) == []
        receipt = collector.finish()
        group = receipt["work"]["pass"]
        if enabled:
            assert calls == ["fixture"]
            assert group["admitted"] == group["completed"] == {"count": 2, "bytes": None}
            assert "work_bytes_unobserved" in receipt["invalid_reasons"]
            if not invalidate_fails:
                assert "incomplete_instrumentation" in receipt["invalid_reasons"]
        else:
            assert calls == []
            assert all(row == {"count": None, "bytes": None} for row in group.values())
        assert context.metadata.get("analysis_incomplete", []) == []
        assert receipt["active_span_count"] == 0
        assert "PRIVATE_" not in json.dumps(receipt)
