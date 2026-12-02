"""WP-Z Z-11: the module-state seed holds only what an external entry point can read.

Z-3 seeds the completed module state into the analysis of every external entry point the module
body never ran, bounded by `_MAX_MODULE_STATE_BINDINGS` with the overflow disclosed as coverage
loss (`taint_module_state_binding_limit`). It used to seed (and count) every module-level
binding holding a source value -- also in files without any such entry point and for bindings
only the module body reads -- so a plain script with more than 256 top-level sources (the
release benchmark's detector-scaling fixture) reported a coverage loss no analysis could have
suffered. Now nothing is seeded without a dormant entry point, and only bindings whose name a
function or class body references are seeded and counted; an `eval` inside such a body can name
any binding, so then every binding counts.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext, RuleResult
from bundleInspector.rules.detectors import taint as taint_module
from bundleInspector.rules.detectors.taint import MODULE_FACTS_METADATA_KEY, TaintFlowDetector
from scripts.benchmark_detection import DETECTOR_SCALING_SIZES, build_detector_scaling_source

_LIMIT_REASON = "taint_module_state_binding_limit"
_BOUND = taint_module._MAX_MODULE_STATE_BINDINGS
_ASSUMPTION = "module_state_unchanged_until_call"


def _analyze(source: str, name: str = "wpz2.js") -> tuple[list[RuleResult], AnalysisContext]:
    parsed = parse_js(source)
    assert parsed.success and parsed.ast is not None, parsed.errors
    ir = build_ir(parsed.ast, name, f"{name}-hash")
    context = AnalysisContext(file_url=name, file_hash=f"{name}-hash", source_content=source)
    return list(TaintFlowDetector().match(ir, context)), context


def _taint_events(context: AnalysisContext) -> list[dict[str, Any]]:
    return [
        event
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("component") == "taint_detector"
    ]


def _limit_events(context: AnalysisContext) -> list[dict[str, Any]]:
    return [event for event in _taint_events(context) if event["reason"] == _LIMIT_REASON]


def _top_level_sources(count: int, keyword: str = "const") -> str:
    # The detector-scaling shape: each binding is read by the module body only.
    return "".join(
        f"{keyword} v{index} = location.hash; document.body.innerHTML = v{index};\n"
        for index in range(count)
    )


def _entry_flows(flows: list[RuleResult], line: int) -> list[tuple[Any, ...]]:
    return [
        (
            flow.metadata["source_line"],
            flow.metadata["evidence"],
            flow.metadata.get("provenance_assumptions"),
        )
        for flow in flows
        if flow.line == line
    ]


# ------------------------------------------------------------------ no entry point: no seed


@pytest.mark.parametrize("size", DETECTOR_SCALING_SIZES)
def test_release_benchmark_scaling_fixture_reports_no_module_state_bound(size: int) -> None:
    flows, context = _analyze(build_detector_scaling_source(size))

    assert len(flows) == size
    assert _taint_events(context) == []


@pytest.mark.parametrize(
    "tail",
    [
        # an ES module whose only function is not exported
        "export const version = 1;\nfunction local() { el.innerHTML = v299; }\n",
        # a classic script whose only top-level function the module body itself runs
        "function boot() { el.innerHTML = v299; }\nboot();\n",
        # no function at all
        "",
    ],
    ids=["unexported-module-function", "script-function-run-by-body", "no-function"],
)
def test_file_without_a_dormant_entry_point_seeds_and_counts_nothing(tail: str) -> None:
    source = _top_level_sources(300) + tail

    _flows, context = _analyze(source)

    assert _limit_events(context) == []


def test_unexported_function_still_starts_from_an_empty_enclosing_state() -> None:
    # Z-3 semantics kept: a function that is not an external entry point gets no module state.
    source = _top_level_sources(300) + "export const version = 1;\nfunction local() { el.innerHTML = v299; }\n"

    flows, context = _analyze(source)

    assert _entry_flows(flows, 302) == []
    assert _limit_events(context) == []


# ------------------------------------------------- an entry point reading binding #300: seeded


def test_entry_point_reading_the_300th_binding_is_seeded_without_a_bound_event() -> None:
    source = _top_level_sources(300) + "export function render() { el.innerHTML = v299; }\n"

    flows, context = _analyze(source)

    assert _entry_flows(flows, 301) == [(300, "confirmed", None)]
    assert _limit_events(context) == []


def test_writable_binding_read_by_an_entry_point_stays_probable() -> None:
    source = _top_level_sources(300, "let") + "export function render() { el.innerHTML = v299; }\n"

    flows, context = _analyze(source)

    assert _entry_flows(flows, 301) == [(300, "probable", [_ASSUMPTION])]
    assert _limit_events(context) == []


def test_binding_read_through_an_in_file_callee_is_seeded() -> None:
    # The entry's run follows `pick()`, which reads the module binding: the readable names are
    # those of every function body, not only the entry's own free identifiers.
    source = (
        _top_level_sources(300)
        + "function pick() { return v299; }\n"
        + "export function render() { el.innerHTML = pick(); }\n"
    )

    flows, context = _analyze(source)

    assert _entry_flows(flows, 302) == [(300, "confirmed", None)]
    assert _limit_events(context) == []


def test_binding_read_through_a_constructed_class_method_is_seeded() -> None:
    source = (
        _top_level_sources(300)
        + "class View { paint() { el.innerHTML = v299; } }\n"
        + "export function render() { new View().paint(); }\n"
    )

    flows, context = _analyze(source)

    assert _entry_flows(flows, 301) == [(300, "confirmed", None)]
    assert _limit_events(context) == []


def test_overwritten_binding_stays_a_proven_negative() -> None:
    source = (
        _top_level_sources(300, "let")
        + "v299 = 'static';\n"
        + "export function render() { el.innerHTML = v299; }\n"
    )

    flows, context = _analyze(source)

    assert _entry_flows(flows, 302) == []
    assert _limit_events(context) == []


# ------------------------------------------- the bound counts only bindings an entry can read


def test_only_bindings_a_function_body_reads_count_against_the_bound() -> None:
    # 300 bindings only the module body reads, 10 more the entry reads: all 10 are seeded.
    readers = "".join(f"el.innerHTML = r{index};" for index in range(10))
    source = (
        _top_level_sources(300)
        + "".join(f"const r{index} = location.hash;\n" for index in range(10))
        + f"export function render() {{ {readers} }}\n"
    )

    flows, context = _analyze(source)

    assert sorted(flow.metadata["source_line"] for flow in flows if flow.line == 311) == list(
        range(301, 311)
    )
    assert _limit_events(context) == []


def test_omitted_readable_binding_is_disclosed() -> None:
    # Every binding is read by a function body; the first `_BOUND` are seeded, the 44 after them
    # (the entry's own `v299` among them) are omitted and disclosed.
    helper_reads = "".join(f"el.innerHTML = v{index};" for index in range(300))
    source = (
        _top_level_sources(300)
        + f"function everything() {{ {helper_reads} }}\n"
        + "export function render() { el.innerHTML = v299; }\n"
    )

    flows, context = _analyze(source)

    assert _entry_flows(flows, 302) == []
    events = _limit_events(context)
    assert len(events) == 1
    assert events[0]["bindings_omitted"] == 300 - _BOUND
    assert events[0]["max_module_state_bindings"] == _BOUND
    assert not events[0].get("coverage_preserved")


def test_eval_inside_a_function_body_makes_every_binding_readable() -> None:
    # `eval` can name a binding no identifier spells: every module source binding counts.
    source = _top_level_sources(300) + "export function run(code) { return eval(code); }\n"

    _flows, context = _analyze(source)

    events = _limit_events(context)
    assert len(events) == 1
    assert events[0]["bindings_omitted"] == 300 - _BOUND


def test_bound_still_applies_to_readable_bindings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(taint_module, "_MAX_MODULE_STATE_BINDINGS", 1)
    source = (
        "const unread = location.search; document.title = unread;\n"
        "const a = location.hash;\nconst b = document.referrer;\n"
        "export function render() { el.innerHTML = a; el.outerHTML = b; }\n"
    )

    flows, context = _analyze(source)

    # `unread` is no candidate, so `a` takes the single slot and only `b` is omitted.
    assert [(flow.metadata["source_kind"], flow.metadata["sink"]) for flow in flows if flow.line == 4] == [
        ("location", "innerhtml=")
    ]
    events = _limit_events(context)
    assert len(events) == 1
    assert events[0]["bindings_omitted"] == 1


# ---------------------------------------------------------------- the readable-name pass itself


def test_readable_names_are_the_identifiers_of_function_and_class_bodies() -> None:
    parsed = parse_js(
        "const top1 = location.hash; top2.x = top1;\n"
        "function f(p) { const o = {short, k: val, [ck]: 1}; o.prop; o[comp];"
        " class A { fld = fi; m() { return mm; } } }\n"
        "const g = () => arrow;\n"
    )
    assert parsed.ast is not None

    names = TaintFlowDetector._module_state_readable_names(parsed.ast)

    assert names is not None
    # body identifiers, shorthand values and computed keys count
    assert {"p", "o", "short", "val", "ck", "comp", "fi", "mm", "arrow"} <= names
    # module-body-only names, member properties and non-computed keys do not
    assert names.isdisjoint({"top1", "top2", "x", "k", "prop", "fld", "m"})


@pytest.mark.parametrize(
    ("source", "unbounded"),
    [
        ("const v = 1; function f() { return eval('v'); }", True),
        ("const v = 1; const f = () => (0, eval)('v');", True),
        # a module-body eval runs before any entry point can
        ("const v = 1; eval('v'); function f() { return 1; }", False),
    ],
)
def test_eval_in_a_body_makes_the_readable_names_unbounded(source: str, unbounded: bool) -> None:
    parsed = parse_js(source)
    assert parsed.ast is not None

    names = TaintFlowDetector._module_state_readable_names(parsed.ast)

    assert (names is None) is unbounded


def test_readable_names_are_computed_once_per_file_and_shared_with_import_replays(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    passes: list[int] = []
    replays: list[int] = []
    original_pass = TaintFlowDetector._module_state_readable_names
    original_entries = taint_module._ModuleReplay.run_entries

    def counting_pass(program: Any) -> frozenset[str] | None:
        passes.append(id(program))
        return original_pass(program)

    def counting_entries(self: Any, program_env: dict[Any, Any], entries: Any) -> None:
        replays.append(len(entries))
        original_entries(self, program_env, entries)

    monkeypatch.setattr(
        TaintFlowDetector, "_module_state_readable_names", staticmethod(counting_pass)
    )
    monkeypatch.setattr(taint_module._ModuleReplay, "run_entries", counting_entries)

    flows, context = _analyze(
        'import { a, b } from "./m.js";\n'
        "const s = location.hash;\n"
        "export function render() { el.innerHTML = a; el.outerHTML = b; frame.srcdoc = s; }\n",
        "view.js",
    )

    facts = context.metadata[MODULE_FACTS_METADATA_KEY]
    assert sorted(sink["imported"] for sink in facts["import_sinks"]) == ["a", "b"]
    assert len(replays) == 2
    assert len(passes) == 1
    assert [(flow.metadata["source_line"], flow.line) for flow in flows] == [(2, 3)]
