"""FIX-T: TaintFlowDetector under a work deadline (R2-03, D4).

At the deadline's soft instant the analysis stops through its existing step-cap path: the flows
found so far are kept (probable, as after any budget hit), no degraded entry starts, and the
existing budget events carry `deadline_reached: True`. The scope pre-pass stops only at the finish
instant. Without a deadline nothing changes.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any

import pytest

from bundleInspector.core.analysis_deadline import AnalysisDeadlineReached, WorkDeadline, activate
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import taint as taint_module
from bundleInspector.rules.detectors.taint import MODULE_FACTS_METADATA_KEY, TaintFlowDetector

_HOUR = 3_600 * 1_000_000_000


def _deadline(*, soft: bool = False, finish: bool = False) -> WorkDeadline:
    now = time.monotonic_ns()
    return WorkDeadline(
        hard_ns=now + 2 * _HOUR,
        soft_ns=now - _HOUR if soft else now + _HOUR,
        walk_ns=now - _HOUR if soft else now + _HOUR,
        finish_ns=now - _HOUR if finish else now + _HOUR,
        timeout_s=30.0,
    )


def _source(fillers: int = 3_000, dormant: int = 40) -> str:
    """A flow in the first statement, enough top-level work to cross the first deadline read,
    then dormant functions with flows of their own (degraded entries once the budget is cut)."""
    parts = ["document.body.innerHTML = location.hash;\n"]
    parts.extend(f"var v{index} = {index} + 1;\n" for index in range(fillers))
    parts.extend(
        f"function dormant{index}() {{ document.getElementById('o{index}').innerHTML = location.search; }}\n"
        for index in range(dormant)
    )
    return "".join(parts)


def _analyze(source: str, detector: TaintFlowDetector | None = None) -> tuple[list[Any], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()
    context = AnalysisContext(file_url="module.js", file_hash=digest, source_content=source)
    ir = build_ir(parsed.ast, context.file_url, digest)
    return list((detector or TaintFlowDetector()).match(ir, context)), context


def _taint_events(context: AnalysisContext) -> dict[str, dict[str, Any]]:
    return {
        event["reason"]: event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "taint_detector"
    }


def _rows(results: list[Any]) -> list[tuple[Any, ...]]:
    return [
        (item.line, item.extracted_value, item.confidence.value, item.metadata.get("evidence"))
        for item in results
    ]


def test_soft_instant_stops_the_analysis_through_the_step_cap() -> None:
    source = _source()
    complete, complete_context = _analyze(source)
    assert len(complete) == 41
    assert "taint_analysis_budget_exhausted" not in _taint_events(complete_context)

    with activate(_deadline(soft=True)):
        cut, cut_context = _analyze(source)

    # The flow found before the cut is kept, probable like after any budget hit.
    assert [row[0] for row in _rows(cut)] == [1]
    assert cut[0].metadata["evidence"] != "confirmed"
    found = _taint_events(cut_context)
    budget = found["taint_analysis_budget_exhausted"]
    assert budget["deadline_reached"] is True
    assert budget["work_cap_hit"] is True
    degraded = found["taint_budget_degraded_entry_analysis"]
    assert degraded["deadline_reached"] is True
    assert degraded["coverage_preserved"] is False
    assert degraded["entries_analyzed"] == 0
    assert degraded["entries_skipped"] == degraded["entries_pending"] > 0


def test_a_budget_cut_without_a_deadline_carries_no_deadline_field(monkeypatch) -> None:
    monkeypatch.setattr(taint_module, "_MAX_WORK", 4_095)
    _, context = _analyze(_source())
    found = _taint_events(context)
    assert "deadline_reached" not in found["taint_analysis_budget_exhausted"]
    assert "deadline_reached" not in found["taint_budget_degraded_entry_analysis"]


def test_soft_instant_between_entries_skips_the_remaining_degraded_entries(monkeypatch) -> None:
    # The primary pass ends at its (lowered) step bound without a deadline; the soft instant
    # passes while the degraded entries run (from the third entry on), so those never start.
    monkeypatch.setattr(taint_module, "_MAX_WORK", 4_095)
    reads = {"count": 0}

    def soft_passed_from_the_third_read() -> bool:
        reads["count"] += 1
        return reads["count"] >= 3

    monkeypatch.setattr(taint_module, "soft_deadline_passed", soft_passed_from_the_third_read)
    _, context = _analyze(_source(fillers=1_400, dormant=10))
    found = _taint_events(context)
    assert "deadline_reached" not in found["taint_analysis_budget_exhausted"]
    degraded = found["taint_budget_degraded_entry_analysis"]
    assert degraded["deadline_reached"] is True
    assert 1 <= degraded["entries_analyzed"] <= 2
    assert degraded["entries_skipped"] == degraded["entries_pending"] - degraded["entries_analyzed"] > 0
    assert degraded["coverage_preserved"] is False


def test_scope_prepass_stops_only_at_the_finish_instant_and_the_detector_stays_reusable() -> None:
    source = _source(fillers=1_500, dormant=5)
    detector = TaintFlowDetector()
    with activate(_deadline(soft=True, finish=True)):
        with pytest.raises(AnalysisDeadlineReached):
            _analyze(source, detector)
    after, after_context = _analyze(source, detector)
    fresh, fresh_context = _analyze(source)
    assert _rows(after) == _rows(fresh)
    assert _taint_events(after_context) == _taint_events(fresh_context)


def test_cross_module_replays_do_not_start_after_the_soft_instant(monkeypatch) -> None:
    source = (
        'import { v } from "./origin.js";\n'
        'const el = document.getElementById("o");\n'
        "el.innerHTML = v;\n"
    )
    _, plain_context = _analyze(source)
    plain_facts = plain_context.metadata[MODULE_FACTS_METADATA_KEY]
    assert plain_facts.get("import_sinks")

    passed = {"value": False}
    original = TaintFlowDetector._module_facts

    def late(self: TaintFlowDetector, *args: Any, **kwargs: Any) -> Any:
        passed["value"] = True  # the soft instant passes after the file's own flows
        return original(self, *args, **kwargs)

    monkeypatch.setattr(taint_module, "soft_deadline_passed", lambda: passed["value"])
    monkeypatch.setattr(TaintFlowDetector, "_module_facts", late)
    _, context = _analyze(source)
    facts = context.metadata.get(MODULE_FACTS_METADATA_KEY)
    assert not (facts or {}).get("import_sinks")
    incomplete = _taint_events(context)["cross_module_facts_incomplete"]
    assert incomplete["limits"] == ["analysis_deadline"]


def test_no_deadline_is_identical() -> None:
    source = _source(fillers=200, dormant=10)
    first, first_context = _analyze(source)
    with activate(None):
        second, second_context = _analyze(source)
    with activate(_deadline()):
        third, third_context = _analyze(source)
    assert _rows(first) == _rows(second) == _rows(third)
    assert (
        first_context.metadata.get("analysis_incomplete")
        == second_context.metadata.get("analysis_incomplete")
        == third_context.metadata.get("analysis_incomplete")
    )
