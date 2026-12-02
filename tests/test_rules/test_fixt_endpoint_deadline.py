"""FIX-T: the EndpointDetector and the syntax index under a work deadline (R2-03, D4).

The provenance walk stops at the deadline's walk instant through its existing work-bound path:
the request syntax it did not reach degrades to the assumed and candidate lanes, nothing is
erased, and the event says coverage is preserved. The long table passes before the walk and the
syntax index stop only at the finish instant (AnalysisDeadlineReached), which the engine turns
into an `interrupted` rule while every other rule's findings are returned.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.core import analysis_deadline
from bundleInspector.core.analysis_deadline import AnalysisDeadlineReached, WorkDeadline, activate
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.secrets import SecretDetector
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.source_syntax import SourceSyntax
from tests.fixtures.wpa_lane_support import ASSUMED_TAG, assumed, candidates, events, lane_a
from tests.test_detection_quality.test_wpa_walk_bounds import _assert_nothing_erased, helper_bundle

_HOUR = 3_600 * 1_000_000_000


def _deadline(*, walk: bool = False, soft: bool = False, finish: bool = False) -> WorkDeadline:
    """A deadline whose named instants have already passed and whose others are an hour away."""
    now = time.monotonic_ns()

    def instant(passed: bool) -> int:
        return now - _HOUR if passed else now + _HOUR

    return WorkDeadline(
        hard_ns=now + 2 * _HOUR,
        soft_ns=instant(soft),
        walk_ns=instant(walk),
        finish_ns=instant(finish),
        timeout_s=30.0,
    )


def _ir_context(source: str) -> tuple[Any, AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and not parsed.partial and parsed.ast is not None
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    context = AnalysisContext(file_url="bundle.js", file_hash=digest, source_content=source)
    return build_ir(parsed.ast, context.file_url, digest), context


def _match(source: str, detector: EndpointDetector | None = None) -> tuple[list[Any], AnalysisContext, EndpointDetector]:
    ir, context = _ir_context(source)
    active = detector or EndpointDetector()
    return list(active.match(ir, context)), context, active


def _rows(results: list[Any]) -> list[tuple[Any, ...]]:
    return [
        (item.value_type, item.extracted_value, item.confidence.value, tuple(item.tags), item.line, item.column)
        for item in results
    ]


def _without(event: dict[str, Any], *keys: str) -> dict[str, Any]:
    return {key: value for key, value in event.items() if key not in keys}


def test_walk_instant_ends_the_walk_through_the_work_bound_path(monkeypatch) -> None:
    source = helper_bundle(60)
    default_limit = endpoint_module._MAX_HTTP_FLOW_WORK
    complete, complete_context, complete_detector = _match(source)
    assert complete_detector._flow_work > 1_024, "the sample must walk past the first deadline read"
    assert not any(event["reason"].startswith("provenance_") for event in events(complete_context))

    with activate(_deadline(walk=True)):
        cut, cut_context, cut_detector = _match(source)

    # The walk read the walk instant at its first 1,024-unit boundary and stopped there; a work
    # bound of 1,023 stops the same walk at the same step, so the evidence is the same.
    monkeypatch.setattr(endpoint_module, "_MAX_HTTP_FLOW_WORK", 1_023)
    bound, bound_context, bound_detector = _match(source)
    assert cut_detector._flow_work == bound_detector._flow_work
    assert _rows(cut) == _rows(bound)

    (deadline_event,) = [e for e in events(cut_context) if e["reason"] == "provenance_deadline_reached"]
    (bound_event,) = [e for e in events(bound_context) if e["reason"] == "provenance_work_budget_exhausted"]
    assert deadline_event == {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "provenance_deadline_reached",
        "partial_results": True,
        "limit": default_limit,
        "coverage_preserved": True,
    }
    assert _without(deadline_event, "reason", "limit") == _without(bound_event, "reason", "limit")
    others = [e for e in events(cut_context) if e is not deadline_event]
    assert others == [e for e in events(bound_context) if e is not bound_event]

    # Nothing is erased: the canary and every generated site stay, proven negatives stay silent,
    # and the unreached sites are published under the assumption.
    _assert_nothing_erased(cut, 1)
    assert sorted(value for value, _ in lane_a(cut)) == sorted(value for value, _ in lane_a(complete))
    assert assumed(cut)
    canary = [item for item in cut if item.extracted_value == "/api/injected/canary"]
    assert canary and all(ASSUMED_TAG in item.tags for item in canary)
    assert {item.confidence.value for item in canary} == {"medium"}


def test_soft_instant_alone_does_not_stop_the_walk() -> None:
    # The walk stops at its own (earlier) walk instant only; without it the walk completes.
    source = helper_bundle(20)
    plain, plain_context, _ = _match(source)
    with activate(_deadline(soft=True)):
        under, under_context, _ = _match(source)
    assert _rows(under) == _rows(plain)
    assert events(under_context) == events(plain_context)


def test_ambiguous_and_provably_silent_calls_keep_their_lanes_at_the_walk_instant() -> None:
    source = (
        helper_bundle(30)
        + 'router.fetch("/users/router-fetch");\n'
        + 'const api = new Map();\napi.get("/users/api-map");\n'
    )
    plain, _, _ = _match(source)
    with activate(_deadline(walk=True)):
        cut, cut_context, _ = _match(source)
    assert any(event["reason"] == "provenance_deadline_reached" for event in events(cut_context))
    for results in (plain, cut):
        # An ambiguous `fetch` member is at most a candidate (P2), a provably non-network call
        # stays silent (P1), with and without the walk instant.
        assert ("/users/router-fetch", "GET", "fetch") in candidates(results)
        rows = lane_a(results) + [(value, method) for value, method, _ in candidates(results)]
        assert not any("/users/api-map" in value for value, _ in rows)


def test_table_passes_stop_at_the_finish_instant_and_the_detector_stays_reusable() -> None:
    source = helper_bundle(10)
    detector = EndpointDetector()
    ir, context = _ir_context(source)
    with activate(_deadline(walk=True, soft=True, finish=True)):
        with pytest.raises(AnalysisDeadlineReached):
            list(detector.match(ir, context))

    other = 'fetch("/api/after/interruption", {method: "POST"});\n' + helper_bundle(3)
    reused, reused_context, _ = _match(other, detector)
    fresh, fresh_context, _ = _match(other)
    assert _rows(reused) == _rows(fresh)
    assert events(reused_context) == events(fresh_context)


class _Clock:
    """A monotonic clock the test moves by hand (core.analysis_deadline reads only this)."""

    def __init__(self) -> None:
        self.now = 0

    def monotonic_ns(self) -> int:
        return self.now


def test_engine_returns_the_other_rules_findings_when_the_endpoint_detector_is_interrupted(
    monkeypatch,
) -> None:
    clock = _Clock()
    monkeypatch.setattr(analysis_deadline, "time", clock)
    original = EndpointDetector._build_named_object_nodes

    def finish_passes_during_the_tables(self: EndpointDetector, ast: Any) -> Any:
        # The detector started inside the window; its first table pass runs past the finish
        # instant (the clock jumps to 1 s before the stop).
        clock.now = 99 * 1_000_000_000
        return original(self, ast)

    monkeypatch.setattr(EndpointDetector, "_build_named_object_nodes", finish_passes_during_the_tables)
    source = 'const awsKey = "AKIAIOSFODNN7EXAMPLA";\n' + helper_bundle(10)
    engine = RuleEngine(RuleConfig())
    engine.register(EndpointDetector())
    engine.register(SecretDetector())
    ir, context = _ir_context(source)

    with activate(WorkDeadline.ending_at(100 * 1_000_000_000, 100.0)):
        findings = engine.analyze(ir, context)

    # The cheap tier ran first and keeps its finding; the endpoint detector is interrupted in its
    # table passes instead of the worker being stopped with nothing returned.
    assert [finding.rule_id for finding in findings] == ["secret-detector"]
    deadline_events = [
        event for event in context.metadata["analysis_incomplete"] if event.get("reason") == "analysis_deadline"
    ]
    assert deadline_events == [{
        "component": "endpoint-detector",
        "reason": "analysis_deadline",
        "phase": "interrupted",
        "partial_results": True,
        "deadline_seconds": 100.0,
    }]


def test_syntax_index_build_stops_at_the_finish_instant() -> None:
    source = helper_bundle(40)
    parsed = parse_js(source)
    assert parsed.ast is not None
    index = SourceSyntax(parsed.ast)
    assert index.build_work > 4_096, "the sample must cross the first deadline read"
    with activate(_deadline(walk=True, soft=True)):
        SourceSyntax(parsed.ast)  # only the finish instant stops the index
    with activate(_deadline(finish=True)):
        with pytest.raises(AnalysisDeadlineReached):
            SourceSyntax(parsed.ast)


def test_no_deadline_leaves_the_detector_unchanged() -> None:
    source = helper_bundle(25)
    first, first_context, first_detector = _match(source)
    with activate(None):
        second, second_context, second_detector = _match(source)
    assert _rows(first) == _rows(second)
    assert events(first_context) == events(second_context)
    assert first_detector._flow_work == second_detector._flow_work
