"""WP-B SHARED-02: a deterministic >200k-node synthetic bundle never loses its sink/flow canaries.

The generated bundle exceeds, with the shipped (unpatched) limits, the public source-binding
verifier budgets (more than 100k AST nodes and 4M structural-digest work) and the taint step
budget (a call fan-out burner runs first at the top level). Canary sinks and flows sit at the very
beginning and the very end of the file, next to benign look-alikes that must stay silent.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors.public_config import (
    _SOURCE_BINDING_BUDGET_REASONS,
    public_static_analysis,
)
from bundleInspector.rules.detectors.sinks import DomSinkDetector
from bundleInspector.rules.detectors.taint import TaintFlowDetector

_MODULES = 2500
_CALLS_PER_MODULE = 4
_FILE = "wpb-large-bundle.js"


def _module(index: int) -> str:
    uses = "+".join(f"f{index}(b{index}[{call % 3}],{call})" for call in range(_CALLS_PER_MODULE))
    return (
        f"function(e,t,n){{var b{index}=[{index},{index + 1},{index + 2}];"
        f"function f{index}(x,y){{if(x>y){{return x*{index}+y}}return b{index}.length+y}}"
        f't.v{index}={uses};e.exports={{id:{index},run:f{index},label:"m{index}"}}}}'
    )


def _bundle() -> str:
    head = (
        'function canaryEarly(){document.getElementById("early").innerHTML=location.hash}\n'
        'function benignEarly(){document.getElementById("early-text").textContent=location.hash}\n'
        'document.getElementById("early-static").innerHTML="<b>static</b>";\n'
    )
    # 8^6 context-sensitive calls from a few dozen nodes: exhausts the taint step budget first.
    burner = "function k0(x){return x+1}\n"
    for level in range(1, 7):
        terms = "+".join(f"k{level - 1}(x)" for _ in range(8))
        burner += f"function k{level}(x){{return {terms}}}\n"
    burner += "var burn=k6(1);\n"
    runtime = (
        "(function(m){var c={};function r(i){if(c[i])return c[i].exports;"
        "var o=c[i]={exports:{}};m[i].call(o.exports,o,o.exports,r);return o.exports}"
        "return r(0)})([\n"
    )
    modules = ",\n".join(_module(index) for index in range(_MODULES))
    tail = (
        "]);\n"
        'function canaryLate(){document.getElementById("late").outerHTML=location.search}\n'
        'function sinkOnly(v){document.getElementById("sink-only").innerHTML=v}\n'
        "function sanitized(){"
        'document.getElementById("sanitized").innerHTML=DOMPurify.sanitize(location.hash)}\n'
        'document.getElementById("x").innerHTML=location.hash;\n'
    )
    return head + burner + runtime + modules + tail


@dataclass(frozen=True)
class _LargeBundleRun:
    source: str
    typed_nodes: int
    binding_valid: bool
    sinks: tuple[tuple[int, str], ...]
    flows: tuple[RuleResult, ...]
    events: tuple[dict, ...]

    def line_of(self, marker: str) -> int:
        lines = [
            number
            for number, text in enumerate(self.source.splitlines(), start=1)
            if marker in text
        ]
        assert len(lines) == 1, marker
        return lines[0]

    def events_of(self, component: str, reason: str) -> list[dict]:
        return [
            event
            for event in self.events
            if event.get("component") == component and event.get("reason") == reason
        ]


@pytest.fixture(scope="module")
def large_bundle_run() -> _LargeBundleRun:
    source = _bundle()
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    typed_nodes = 0
    pending: list[object] = [parsed.ast]
    while pending:
        current = pending.pop()
        if isinstance(current, dict):
            if isinstance(current.get("type"), str):
                typed_nodes += 1
            pending.extend(value for key, value in current.items() if key not in {"loc", "range"})
        elif isinstance(current, list):
            pending.extend(current)
    ir = build_ir(parsed.ast, _FILE, "wpb-large-bundle-hash")
    # One context for both detectors, as the rule engine runs them.
    context = AnalysisContext(file_url=_FILE, file_hash="wpb-large-bundle-hash", source_content=source)
    binding_valid = public_static_analysis(ir, context).source_binding_valid
    sinks = tuple(
        sorted((finding.line, finding.extracted_value) for finding in DomSinkDetector().match(ir, context))
    )
    flows = tuple(sorted(TaintFlowDetector().match(ir, context), key=lambda finding: finding.line))
    events = tuple(
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    )
    return _LargeBundleRun(source, typed_nodes, binding_valid, sinks, flows, events)


def test_large_bundle_exceeds_the_budgets_it_is_meant_to_exercise(
    large_bundle_run: _LargeBundleRun,
) -> None:
    assert large_bundle_run.typed_nodes > 200_000
    budget = large_bundle_run.events_of("taint_detector", "taint_analysis_budget_exhausted")
    assert len(budget) == 1
    assert budget[0]["work_cap_hit"] is True


def test_large_bundle_keeps_every_canary_sink(large_bundle_run: _LargeBundleRun) -> None:
    run = large_bundle_run
    expected = {
        (run.line_of('"early"'), "innerHTML="),
        (run.line_of('"late"'), "outerHTML="),
        (run.line_of('"sink-only"'), "innerHTML="),
        (run.line_of('"sanitized"'), "innerHTML="),
        (run.line_of('"x"'), "innerHTML="),
    }

    assert expected <= set(run.sinks)
    # a static HTML assignment is not a sink
    assert run.line_of('"early-static"') not in {line for line, _value in run.sinks}


def test_large_bundle_keeps_every_canary_flow_as_probable(
    large_bundle_run: _LargeBundleRun,
) -> None:
    run = large_bundle_run

    assert [(flow.line, flow.extracted_value) for flow in run.flows] == [
        (run.line_of('"early"'), "URL/location -> innerhtml="),
        (run.line_of('"late"'), "URL/location -> outerhtml="),
        (run.line_of('"x"'), "URL/location -> innerhtml="),
    ]
    # textContent, static HTML, an unknown parameter and DOMPurify output stay flow-free
    assert all(flow.metadata["confirmed"] is False for flow in run.flows)
    assert all(flow.metadata["evidence"] == "probable" for flow in run.flows)
    assert all(flow.metadata["analysis_incomplete"] is True for flow in run.flows)


def test_large_bundle_discloses_each_degraded_tier(large_bundle_run: _LargeBundleRun) -> None:
    run = large_bundle_run

    degraded = run.events_of("taint_detector", "taint_budget_degraded_entry_analysis")
    assert len(degraded) == 1
    assert degraded[0]["entries_skipped"] == 0
    assert degraded[0]["entries_analyzed"] == degraded[0]["entries_pending"]
    # The public verifier is the single binding authority: it keeps this budget-capped,
    # parser-sealed bundle bound (degraded) and discloses that with one coverage-preserving cap
    # event of its own. The sink and taint detectors add no binding event.
    assert run.binding_valid is True
    public = [
        event
        for event in run.events
        if event.get("component") == "public_config_detector"
        and event.get("phase") == "static_atob_authority"
    ]
    assert len(public) == 1
    assert public[0]["reason"] in _SOURCE_BINDING_BUDGET_REASONS
    assert public[0]["coverage_preserved"] is True
    assert not [
        event for event in run.events if event.get("reason") == "source_binding_unverified"
    ]
