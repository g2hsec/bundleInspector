"""FIX-T: rule engine run order, canonical output order and deadline semantics (R2-03, D2/D3)."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.core import analysis_deadline as analysis_deadline_module
from bundleInspector.core.analysis_deadline import AnalysisDeadlineReached, WorkDeadline, activate
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules import engine as engine_module
from bundleInspector.rules.base import AnalysisContext, BaseRule, RuleResult
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Confidence, Severity

_REPO = Path(__file__).resolve().parents[2]
_SECOND = 1_000_000_000


def _ir_and_context(source: str, url: str = "https://example.test/app.js") -> tuple[Any, AnalysisContext]:
    parsed = parse_js(source)
    ir = build_ir(parsed.ast, url, "h")
    return ir, AnalysisContext(file_url=url, file_hash="h", source_content=source, is_first_party=True)


def _dump(findings: list[Any]) -> list[str]:
    return [
        json.dumps(finding.model_dump(mode="json", exclude={"id", "created_at"}), sort_keys=True, default=str)
        for finding in findings
    ]


def _expired() -> WorkDeadline:
    return WorkDeadline.ending_at(time.monotonic_ns() - _SECOND, 30.0)


class _Probe(BaseRule):
    """A rule that records when it ran and yields a fixed number of secret-like results."""

    category = Category.SECRET
    severity = Severity.LOW

    def __init__(self, rule_id: str, log: list[str], results: int = 1, *, raise_after: int | None = None,
                 raise_on_create: bool = False, before_result: Callable[[], None] | None = None) -> None:
        self.id = rule_id
        self.name = rule_id
        self.log = log
        self.results = results
        self.raise_after = raise_after
        self.raise_on_create = raise_on_create
        self.before_result = before_result

    def match(self, ir: Any, context: AnalysisContext) -> Iterator[RuleResult]:
        if self.raise_on_create:
            raise AnalysisDeadlineReached
        self.log.append(self.id)
        return self._results()

    def _results(self) -> Iterator[RuleResult]:
        for index in range(self.results):
            if self.raise_after is not None and index == self.raise_after:
                raise AnalysisDeadlineReached
            if self.before_result is not None:
                self.before_result()
            yield RuleResult(
                rule_id=self.id, category=Category.SECRET, severity=Severity.LOW,
                confidence=Confidence.HIGH, title=f"{self.id} {index}", description="probe",
                extracted_value=f"{self.id}-value-{index}", value_type="probe", line=1, column=index,
            )


def _engine_with(*rules: BaseRule) -> RuleEngine:
    engine = RuleEngine(RuleConfig())
    for rule in rules:
        engine.register(rule)
    return engine


def test_default_rules_run_in_tier_order_and_keep_registration_order_for_output() -> None:
    engine = RuleEngine(RuleConfig())
    engine.register_defaults()
    order = [type(rule).__name__ for _position, rule in engine_module._rule_run_order(engine.rules)]
    assert order == [
        "SecretDetector", "PublicConfigDetector", "DomainDetector", "FlagDetector", "DebugDetector",
        "ChunkAnalyzer", "EndpointDetector", "RouteDetector", "DomSinkDetector", "FileUploadDetector",
        "TaintFlowDetector",
    ]
    assert [type(rule).__name__ for rule in engine.rules][0] == "EndpointDetector"


def test_unknown_rules_run_after_the_builtin_tiers_in_registration_order() -> None:
    log: list[str] = []
    engine = RuleEngine(RuleConfig())
    engine.register(_Probe("custom-a", log))
    engine.register_defaults()
    engine.register(_Probe("custom-b", log))
    order = [rule.id for _position, rule in engine_module._rule_run_order(engine.rules)]
    assert order[-2:] == ["custom-a", "custom-b"]


def _corpus_sources() -> list[Path]:
    picks = [
        _REPO / "tests" / "corpus" / "generated" / "route_negative.js",
        _REPO / "tests" / "corpus" / "generated" / "secret_known_positive.js",
        _REPO / "tests" / "corpus" / "generated" / "flow_confirmed_positive.js",
        _REPO / "tests" / "corpus" / "generated" / "endpoint_positive.js",
    ]
    return [path for path in picks if path.exists()]


@pytest.mark.parametrize(
    "source",
    [
        # route clue and endpoint clue on one occurrence (cross-rule collapse after the merge)
        'const routes=[{path:"/admin/users"}];fetch("/admin/users",{method:"POST"});\n'
        'const k="AKIAIOSFODNN7EXAMPLA";location.hash&&(document.body.innerHTML=location.hash);',
        'import axios from "axios";const api=axios.create({baseURL:"https://api.example.test/v1"});'
        'api.get("/orders");window.__FLAGS__={beta:true};',
    ],
)
def test_output_and_ordered_events_equal_the_registration_order_execution(monkeypatch, source) -> None:
    def run(order: Any) -> tuple[list[str], list[str]]:
        monkeypatch.setattr(engine_module, "_rule_run_order", order)
        engine = RuleEngine(RuleConfig())
        engine.register_defaults()
        ir, context = _ir_and_context(source)
        findings = engine.analyze(ir, context)
        events = [json.dumps(event, sort_keys=True) for event in context.metadata.get("analysis_incomplete", [])]
        return _dump(findings), events

    tiered = run(engine_module._rule_run_order)
    registration = run(lambda rules: list(enumerate(rules)))
    assert tiered == registration
    assert tiered[0], "the sample must produce findings"


def test_corpus_files_are_identical_under_the_tier_order(monkeypatch) -> None:
    sources = _corpus_sources()
    if not sources:
        pytest.skip("generated corpus not present")
    original = engine_module._rule_run_order
    for path in sources:
        source = path.read_text(encoding="utf-8")
        results = []
        for order in (original, lambda rules: list(enumerate(rules))):
            monkeypatch.setattr(engine_module, "_rule_run_order", order)
            engine = RuleEngine(RuleConfig())
            engine.register_defaults()
            ir, context = _ir_and_context(source, url=path.as_uri())
            findings = engine.analyze(ir, context)
            results.append((_dump(findings), list(context.metadata.get("analysis_incomplete", []))))
        assert results[0] == results[1], path.name


def test_expired_soft_instant_starts_no_rule_and_names_every_enabled_rule() -> None:
    log: list[str] = []
    disabled = _Probe("disabled-rule", log)
    disabled.enabled = False
    engine = _engine_with(_Probe("first", log), disabled, _Probe("second", log))
    ir, context = _ir_and_context("const a = 1;")
    with activate(_expired()):
        findings = engine.analyze(ir, context)
    assert findings == [] and log == []
    events = context.metadata["analysis_incomplete"]
    assert events == [
        {"component": "first", "reason": "analysis_deadline", "phase": "not_started",
         "partial_results": True, "deadline_seconds": 30.0},
        {"component": "second", "reason": "analysis_deadline", "phase": "not_started",
         "partial_results": True, "deadline_seconds": 30.0},
    ]


def test_category_filtered_rules_are_not_reported_as_not_started() -> None:
    log: list[str] = []
    engine = RuleEngine(RuleConfig(enabled_categories=["endpoint"]))
    engine.register(_Probe("secret-probe", log))
    ir, context = _ir_and_context("const a = 1;")
    with activate(_expired()):
        engine.analyze(ir, context)
    assert context.metadata.get("analysis_incomplete", []) == []


def test_interrupted_rule_keeps_earlier_results_and_later_rules_do_not_start() -> None:
    log: list[str] = []
    engine = _engine_with(
        _Probe("one", log, results=2),
        _Probe("two", log, results=3, raise_after=1),
        _Probe("three", log, results=1),
    )
    ir, context = _ir_and_context("const a = 1;")
    with activate(WorkDeadline.starting_now(300.0)):
        findings = engine.analyze(ir, context)
    assert log == ["one", "two"]
    assert [finding.extracted_value for finding in findings] == [
        "one-value-0", "one-value-1", "two-value-0",
    ]
    reasons = [(event["component"], event["phase"]) for event in context.metadata["analysis_incomplete"]]
    assert reasons == [("two", "interrupted"), ("three", "not_started")]


def test_interruption_while_creating_the_matcher_is_contained() -> None:
    log: list[str] = []
    engine = _engine_with(_Probe("one", log), _Probe("two", log, raise_on_create=True), _Probe("three", log))
    ir, context = _ir_and_context("const a = 1;")
    with activate(WorkDeadline.starting_now(300.0)):
        findings = engine.analyze(ir, context)
    assert [finding.extracted_value for finding in findings] == ["one-value-0"]
    phases = {event["component"]: event["phase"] for event in context.metadata["analysis_incomplete"]}
    assert phases == {"two": "interrupted", "three": "not_started"}


class _SteppedClock:
    """A monotonic clock that only moves when a result is produced (deterministic deadlines)."""

    def __init__(self, start_ns: int, step_ns: int) -> None:
        self.now_ns = start_ns
        self.step_ns = step_ns

    def monotonic_ns(self) -> int:
        return self.now_ns

    def step(self) -> None:
        self.now_ns += self.step_ns


def test_finish_instant_stops_consuming_a_rule_between_results(monkeypatch) -> None:
    # The work deadline reads time.monotonic_ns(); on a stepped clock each result costs exactly
    # 0.05 s, so where the engine stops no longer depends on how busy the machine is (a real
    # 0.05 s sleep per result could not even produce the first result before the finish instant
    # with every core saturated).
    clock = _SteppedClock(start_ns=time.monotonic_ns(), step_ns=50_000_000)
    monkeypatch.setattr(
        analysis_deadline_module, "time", SimpleNamespace(monotonic_ns=clock.monotonic_ns)
    )
    log: list[str] = []
    engine = _engine_with(_Probe("slow", log, results=50, before_result=clock.step))
    ir, context = _ir_and_context("const a = 1;")
    # 2 s window: finish instant 0.2 s before the stop; the rule would need 2.5 s.
    deadline = WorkDeadline.starting_now(2.0)
    started_ns = clock.now_ns
    with activate(deadline):
        findings = engine.analyze(ir, context)
    # The engine checks the finish instant before each result: it consumes the results that
    # complete before that instant and none after it, and stops before the stop instant.
    produced_before_finish = -(-(deadline.finish_ns - started_ns) // clock.step_ns)
    assert 0 < produced_before_finish < 50
    assert len(findings) == produced_before_finish
    assert clock.now_ns < deadline.hard_ns
    assert context.metadata["analysis_incomplete"][-1]["phase"] == "interrupted"


def test_no_active_deadline_never_reports_deadline_events() -> None:
    log: list[str] = []
    engine = _engine_with(_Probe("one", log, results=3))
    ir, context = _ir_and_context("const a = 1;")
    findings = engine.analyze(ir, context)
    assert len(findings) == 3
    assert context.metadata.get("analysis_incomplete", []) == []


def test_post_processing_still_applies_to_partial_results() -> None:
    engine = RuleEngine(RuleConfig(min_confidence="high"))
    log: list[str] = []
    low = _Probe("low", log)
    engine.register(low)
    original = low._results

    def low_confidence() -> Iterator[RuleResult]:
        for result in original():
            result.confidence = Confidence.LOW
            yield result

    low._results = low_confidence  # type: ignore[method-assign]
    engine.register(_Probe("cut", log, results=2, raise_after=0))
    ir, context = _ir_and_context("const a = 1;")
    with activate(WorkDeadline.starting_now(300.0)):
        findings = engine.analyze(ir, context)
    assert findings == []  # the LOW result is still removed by the confidence threshold
    assert context.metadata["analysis_incomplete"][0]["component"] == "cut"


def test_post_processing_always_completes_with_the_deadline_disarmed(monkeypatch) -> None:
    from bundleInspector.core.analysis_deadline import current_deadline, deadline_checkpoint

    seen: list[object] = []
    native = RuleEngine._post_process

    def spy(self: RuleEngine, *args: Any, **kwargs: Any) -> Any:
        seen.append(current_deadline())
        deadline_checkpoint()  # would raise if the finish instant were armed here
        return native(self, *args, **kwargs)

    monkeypatch.setattr(RuleEngine, "_post_process", spy)
    log: list[str] = []
    engine = _engine_with(_Probe("one", log, results=2))
    ir, context = _ir_and_context("const a = 1;")
    now = time.monotonic_ns()
    finish_passed = WorkDeadline(
        hard_ns=now + 3_600 * _SECOND, soft_ns=now + 3_600 * _SECOND,
        walk_ns=now + 3_600 * _SECOND, finish_ns=now - _SECOND, timeout_s=30.0,
    )
    with activate(finish_passed):
        engine.analyze(ir, context)
        assert current_deadline() is finish_passed
    assert seen == [None]


def test_a_produced_result_is_always_converted(monkeypatch) -> None:
    from bundleInspector.core.analysis_deadline import current_deadline, deadline_checkpoint

    log: list[str] = []
    probe = _Probe("one", log, results=2)
    native = probe.to_finding
    armed: list[object] = []

    def converting(result: RuleResult, context: AnalysisContext) -> Any:
        armed.append(current_deadline())
        deadline_checkpoint()  # would raise if the finish instant were armed here
        return native(result, context)

    monkeypatch.setattr(probe, "to_finding", converting)
    engine = _engine_with(probe)
    ir, context = _ir_and_context("const a = 1;")
    with activate(WorkDeadline.starting_now(300.0)):
        findings = engine.analyze(ir, context)
    assert len(findings) == 2 and armed == [None, None]
