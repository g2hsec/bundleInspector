"""FIX-RX2 item 1: a partial parse degrades flag, route and taint detection, it never silences it.

Before FIX-RX2 one syntax error (or one undecodable literal, one conversion cap) anywhere in a file made
FlagDetector skip its structural lane, RouteDetector drop its semantic path and TaintFlowDetector
abstain for the WHOLE file (`partial_ast_authority`): every flag SDK read, client route and data flow
of the file was lost. Now each maximal run of statements that did parse is analysed again as a
complete program of its own (the file with everything else blanked, coordinates unchanged) and its
findings are published under the explicit `partial_parse` assumption. A data flow is published only
from an ISOLATED fragment - self-contained, and no global it uses redefined anywhere else in the file -
so a fragment boundary never fabricates a flow: the negatives below put the kill, the sanitizer, the
def, the callee or a redefinition of a used global in another fragment or in the unparsed text.
"""

from __future__ import annotations

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules import partial_parse_recovery
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.rules.partial_parse_recovery import (
    fragment_is_self_contained,
    masked_source,
    plan_recovered_fragments,
)
from bundleInspector.storage.models import Confidence
from tests.fixtures.fixrx_hostile_corpus import (
    ANCHOR_SOURCE,
    COMPLETE_PARSE_ANCHORS,
    analyze,
)

_BROKEN = "\n\nvar broken = ;\n\n"
_REPLAYED_RULES = {"flag-detector", "route-detector", "taint-flow-detector"}
_FLOW = ("taint-flow-detector", "taint_flow", "URL/location -> innerhtml=")
_MODES = [pytest.param(False, id="unhinted"), pytest.param(True, id="hinted")]


def _flows(result) -> list:
    return [item for item in result.findings if item.rule_id == "taint-flow-detector"]


def _replay_event(result) -> dict:
    events = [event for event in result.events if event.get("component") == "partial_parse_recovery"]
    assert len(events) == 1
    return events[0]


@pytest.mark.parametrize("hinted", _MODES)
@pytest.mark.parametrize(
    "source",
    [
        pytest.param(ANCHOR_SOURCE + _BROKEN, id="error_after"),
        pytest.param(_BROKEN + ANCHOR_SOURCE, id="error_before"),
        pytest.param(ANCHOR_SOURCE + "\n\nvar bad = '" + chr(92) + "x4G';\n", id="undecodable_literal"),
    ],
)
def test_partial_parse_keeps_every_detector(source: str, hinted: bool) -> None:
    result = analyze(source, hinted=hinted)

    assert result.error is None
    assert result.parse.partial is True
    found = {(item.rule_id, item.value_type, item.extracted_value) for item in result.findings}
    assert COMPLETE_PARSE_ANCHORS <= found
    event = _replay_event(result)
    assert event["coverage_preserved"] is False
    assert event["partial_results"] is True
    assert event["added_findings"] >= 3


@pytest.mark.parametrize("hinted", _MODES)
def test_replayed_findings_carry_the_partial_parse_assumption(hinted: bool) -> None:
    source = ANCHOR_SOURCE + _BROKEN
    result = analyze(source, hinted=hinted)

    replayed = [item for item in result.findings if "partial-parse" in item.tags]
    assert {item.rule_id for item in replayed} == _REPLAYED_RULES
    lines = source.split("\n")
    for item in replayed:
        assert item.metadata["analysis_assumptions"] == ["partial_parse"]
        # The endpoint Lane A `provenance-assumed` contract (P3) is not borrowed.
        assert "provenance-assumed" not in item.tags
        assert item.metadata["partial_parse_fragment"]["start_line"] >= 1
        assert item.confidence in {Confidence.MEDIUM, Confidence.LOW}
        assert item.evidence.file_hash == "fixrx"
        start_line, end_line = item.evidence.snippet_lines
        assert item.evidence.snippet == "\n".join(lines[start_line - 1 : end_line])
    flow = next(item for item in replayed if item.rule_id == "taint-flow-detector")
    assert flow.metadata["confirmed"] is False
    assert flow.metadata["evidence"] == "probable"
    assert flow.confidence == Confidence.LOW


@pytest.mark.parametrize("hinted", _MODES)
def test_flow_inside_one_self_contained_fragment_is_reported_as_probable(hinted: bool) -> None:
    source = "var x = location.hash;\ndocument.body.innerHTML = x;" + _BROKEN

    flows = _flows(analyze(source, hinted=hinted))

    assert [(item.extracted_value, item.metadata["confirmed"]) for item in flows] == [
        (_FLOW[2], False)
    ]


_FABRICATION_NEGATIVES = {
    # The def and the sink sit in different fragments: a dropped `x = sanitize(x)` may sit between.
    "def_and_sink_in_different_fragments": (
        "var x = location.hash;" + _BROKEN + "document.body.innerHTML = x;\n"
    ),
    # The complete program kills the global through a function another fragment defines.
    "kill_in_another_fragment": (
        "function reset() { x = 'safe'; }" + _BROKEN
        + "var x = location.hash;\nreset();\ndocument.body.innerHTML = x;\n"
    ),
    "sanitizer_in_another_fragment": (
        "function sanitize(v) { return ''; }" + _BROKEN
        + "var x = location.hash;\ndocument.body.innerHTML = sanitize(x);\n"
    ),
    "kill_through_the_global_object": (
        "window.reset = function () { x = 'safe'; };" + _BROKEN
        + "var x = location.hash;\nwindow.reset();\ndocument.body.innerHTML = x;\n"
    ),
    "kill_through_top_level_this": (
        "this.reset = function () { x = 'safe'; };" + _BROKEN
        + "var x = location.hash;\nthis.reset();\ndocument.body.innerHTML = x;\n"
    ),
    "flow_inside_the_unparsed_statement": "\n\ndocument.body.innerHTML = location.hash +;\n\nvar ok = 1;\n",
    "flow_through_an_imported_binding": (
        "import { value } from './v';\ndocument.body.innerHTML = value;" + _BROKEN
    ),
    "flow_through_a_with_scope": (
        "with (obj) { document.body.innerHTML = location.hash; }" + _BROKEN
    ),
}


@pytest.mark.parametrize("hinted", _MODES)
@pytest.mark.parametrize("name", sorted(_FABRICATION_NEGATIVES))
def test_a_fragment_boundary_never_fabricates_a_flow(name: str, hinted: bool) -> None:
    result = analyze(_FABRICATION_NEGATIVES[name], hinted=hinted)

    assert result.error is None
    assert result.parse.partial is True
    assert _flows(result) == []


# Code outside the fragment that redefines a global the fragment's flow uses. The analysis of the
# complete program sees the redefinition (no flow, or a neutralized one); the fragment alone would
# not, so its data flows must not be replayed - wherever the redefinition sits.
_OUTSIDE_REDEFINITIONS = {
    "function_declaration": ("function setTimeout(code) {}", "setTimeout(location.hash);"),
    "identifier_assignment": ("setTimeout = function (code) {};", "setTimeout(location.hash);"),
    "member_assignment": ("document.write = function (v) {};", "document.write(location.hash);"),
    "global_object_member": (
        "window.setTimeout = function (code) {};",
        "setTimeout(location.hash);",
    ),
    "redeclared_sanitizer": (
        "function decodeURIComponent(v) { return ''; }",
        "document.body.innerHTML = decodeURIComponent(location.hash);",
    ),
    "lexical_shadow": (
        "let location = { hash: 'safe' };",
        "document.body.innerHTML = location.hash;",
    ),
    "class_shadow": (
        "class URLSearchParams { get() { return 'safe'; } }",
        "document.body.innerHTML = new URLSearchParams(location.search).get('q');",
    ),
    "define_property": (
        "Object.defineProperty(document, 'write', { value: function (v) {} });",
        "document.write(location.hash);",
    ),
    "patch_inside_a_function": (
        "function init() { document.write = function (v) {}; }",
        "document.write(location.hash);",
    ),
    "redefinition_in_unparsed_text": (
        "function setTimeout(code) { var x = ; }",
        "setTimeout(location.hash);",
    ),
}


@pytest.mark.parametrize("hinted", _MODES)
@pytest.mark.parametrize("order", ["redefinition_first", "flow_first"])
@pytest.mark.parametrize("name", sorted(_OUTSIDE_REDEFINITIONS))
def test_an_outside_redefinition_never_lets_a_flow_be_replayed(
    name: str, order: str, hinted: bool
) -> None:
    redefinition, flow = _OUTSIDE_REDEFINITIONS[name]
    parts = (redefinition, flow) if order == "redefinition_first" else (flow, redefinition)
    result = analyze(parts[0] + _BROKEN + parts[1] + "\n", hinted=hinted)

    assert result.error is None
    assert result.parse.partial is True
    assert [item for item in _flows(result) if "partial-parse" in item.tags] == []


@pytest.mark.parametrize("hinted", _MODES)
def test_isolated_statements_of_a_larger_fragment_keep_their_flow(hinted: bool) -> None:
    # `foo` is not a platform global, so the fragment as a whole is not isolated: its own analysis
    # finds the flow but withholds it; the flow's statement is isolated on its own and is replayed
    # alone (one more replay), the other statement is a counted skip.
    source = "var x = foo();\ndocument.write(location.hash);" + _BROKEN

    result = analyze(source, hinted=hinted)

    replayed = [item for item in _flows(result) if "partial-parse" in item.tags]
    assert [item.extracted_value for item in replayed] == ["URL/location -> document.write()"]
    event = _replay_event(result)
    assert event["skipped"] == {"data_flow_not_self_contained": 1}
    assert event["replayed_fragments"] == 2


@pytest.mark.parametrize("hinted", _MODES)
def test_isolated_runs_of_a_fragment_share_one_replay(hinted: bool) -> None:
    # Two isolated statements around a non-isolated one: one data-flow replay of both (the middle
    # statement masked) yields both flows, each attributed to its own run.
    source = (
        "document.write(location.hash);\nvar y = foo();\nsetTimeout(location.search);" + _BROKEN
    )

    result = analyze(source, hinted=hinted)

    replayed = sorted(
        (item.extracted_value, item.metadata["partial_parse_fragment"]["start_line"])
        for item in _flows(result)
        if "partial-parse" in item.tags
    )
    assert replayed == [
        ("URL/location -> document.write()", 1),
        ("URL/location -> settimeout()", 3),
    ]
    event = _replay_event(result)
    assert event["replayed_fragments"] == 2
    assert event["skipped"] == {"data_flow_not_self_contained": 1}


@pytest.mark.parametrize("hinted", _MODES)
def test_runs_that_would_merge_once_masked_are_replayed_alone(hinted: bool) -> None:
    # Masking `foo();` would join `document.write(location.hash)` (no semicolon) and the next
    # line's `(function () {...})()` into one call: the shared replay is refused and each run is
    # replayed on its own, so neither flow is lost or mis-parsed.
    source = (
        "document.write(location.hash)\nfoo();\n"
        "(function () { document.write(location.search); })();" + _BROKEN
    )

    result = analyze(source, hinted=hinted)

    replayed = sorted(
        item.evidence.line for item in _flows(result) if "partial-parse" in item.tags
    )
    assert replayed == [1, 3]
    assert _replay_event(result)["skipped"]["fragment_split"] == 1


@pytest.mark.parametrize("hinted", _MODES)
def test_a_withheld_flow_outside_the_isolated_statements_costs_no_replay(hinted: bool) -> None:
    # The fragment's own analysis withholds the flow from line 1 to line 3 (through `x`, past the
    # unknown `foo()`); only line 1 is isolated, so no replay of fewer statements could find it:
    # it is not attempted, and the two non-isolated statements are counted.
    source = "var x = location.hash;\nfoo();\ndocument.write(x);" + _BROKEN

    result = analyze(source, hinted=hinted)

    assert [item for item in _flows(result) if "partial-parse" in item.tags] == []
    event = _replay_event(result)
    assert event["replayed_fragments"] == 1
    assert event["skipped"] == {"data_flow_not_self_contained": 2}


@pytest.mark.parametrize("hinted", _MODES)
def test_a_fragment_without_any_flow_is_not_split(hinted: bool) -> None:
    # Not isolated (free `foo`, `bar`), but its own analysis finds no flow: no statement of it can
    # carry one alone, so nothing is replayed again and nothing is lost or disclosed.
    result = analyze("var a = foo();\nvar b = bar(a);\nconsole.log(b);" + _BROKEN, hinted=hinted)

    assert _flows(result) == []
    assert not any(event.get("component") == "partial_parse_recovery" for event in result.events)


@pytest.mark.parametrize("hinted", _MODES)
def test_an_outside_redefinition_is_a_disclosed_skip(hinted: bool) -> None:
    source = "setTimeout(location.hash);" + _BROKEN + "function setTimeout(code) {}\n"

    result = analyze(source, hinted=hinted)

    assert _replay_event(result)["skipped"]["data_flow_redefined_outside"] >= 1
    assert [item for item in _flows(result) if "partial-parse" in item.tags] == []


@pytest.mark.parametrize("hinted", _MODES)
@pytest.mark.parametrize(
    "outside",
    [
        pytest.param("if (1) { document.title = 'x'; }", id="unrelated_member_of_the_same_global"),
        pytest.param("var unrelated = location.search.length;", id="unrelated_declaration"),
    ],
)
def test_unrelated_outside_code_keeps_the_replayed_flow(outside: str, hinted: bool) -> None:
    result = analyze("document.write(location.hash);" + _BROKEN + outside + "\n", hinted=hinted)

    replayed = [item for item in _flows(result) if "partial-parse" in item.tags]
    assert [(item.extracted_value, item.metadata["confirmed"]) for item in replayed] == [
        ("URL/location -> document.write()", False)
    ]


@pytest.mark.parametrize("hinted", _MODES)
def test_complete_parse_is_not_replayed(hinted: bool) -> None:
    result = analyze(ANCHOR_SOURCE, hinted=hinted)

    assert result.parse.partial is False
    assert not any("partial-parse" in item.tags for item in result.findings)
    assert not any(event.get("component") == "partial_parse_recovery" for event in result.events)


def test_replay_budget_is_disclosed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(partial_parse_recovery, "MAX_REPLAYS", 2)
    monkeypatch.setattr("bundleInspector.rules.engine.MAX_REPLAYS", 2)
    source = "".join(f"var f{i} = ldClient.variation('flag-{i}', false);" + _BROKEN for i in range(5))

    event = _replay_event(analyze(source, hinted=True))

    assert event["skipped"]["replay_budget"] == 3
    assert event["replayed_fragments"] == 2


def test_a_recovery_failure_keeps_the_files_findings(monkeypatch: pytest.MonkeyPatch) -> None:
    def explode(*_args, **_kwargs):
        raise RuntimeError("hostile fragment plan")

    monkeypatch.setattr("bundleInspector.rules.engine.plan_recovered_fragments", explode)
    source = ANCHOR_SOURCE + _BROKEN
    result = analyze(source, hinted=True)

    assert ("secret-detector", "github_pat") in {(i.rule_id, i.value_type) for i in result.findings}
    event = _replay_event(result)
    assert event["reason"] == "partial_parse_recovery_failed"
    assert event["error_type"] == "RuntimeError"


def test_a_deadline_inside_a_replay_keeps_the_files_findings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # `RuleEngine.analyze` never lets the work deadline escape (callers rely on it): a finish
    # instant reached in a replay step outside a detector ends the replays, keeps every finding and
    # is disclosed.
    from bundleInspector.core.analysis_deadline import (
        ANALYSIS_DEADLINE_REASON,
        AnalysisDeadlineReached,
    )

    def deadline(*_args, **_kwargs):
        raise AnalysisDeadlineReached()

    monkeypatch.setattr("bundleInspector.rules.engine.parse_js", deadline)
    result = analyze(ANCHOR_SOURCE + _BROKEN, hinted=True)

    assert result.error is None
    assert ("secret-detector", "github_pat") in {(i.rule_id, i.value_type) for i in result.findings}
    assert _replay_event(result)["skipped"][ANALYSIS_DEADLINE_REASON] >= 1


def test_replays_end_by_the_soft_instant_of_the_assets_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The asset's deadline keeps a reserve after its soft instant for finishing its own results;
    # replay work (extra work on a partial file) runs in a window that ends at that soft instant.
    from bundleInspector.core.analysis_deadline import WorkDeadline, activate, current_deadline

    seen = []
    original = RuleEngine._analyze_rules

    def spy(self, ir, context):
        if not self._partial_parse_replay:
            seen.append(current_deadline())
        return original(self, ir, context)

    monkeypatch.setattr(RuleEngine, "_analyze_rules", spy)
    outer = WorkDeadline.starting_now(600.0)
    with activate(outer):
        result = analyze(ANCHOR_SOURCE + _BROKEN, hinted=True)

    assert any("partial-parse" in item.tags for item in result.findings)
    assert seen
    assert all(item is not None and item.hard_ns == outer.soft_ns for item in seen)


def test_disabled_detectors_are_not_replayed() -> None:
    config = RuleConfig()
    engine = RuleEngine(config)
    engine.register_defaults()
    for rule in engine.rules:
        if rule.id == "taint-flow-detector":
            rule.enabled = False
    source = (
        "if (ldClient.variation('new-checkout-flow', false)) { console.log('x'); }\n"
        "document.body.innerHTML = location.hash;" + _BROKEN
    )
    parsed = parse_js(source, language_hint="javascript")
    context = AnalysisContext(
        file_url="https://example.com/a.js", file_hash="h", source_content=source
    )

    findings = engine.analyze(build_ir(parsed.ast, "https://example.com/a.js", "h"), context)

    assert not any(item.rule_id == "taint-flow-detector" for item in findings)
    assert [item.rule_id for item in findings if "partial-parse" in item.tags] == ["flag-detector"]
    events = [e for e in context.metadata["analysis_incomplete"] if e.get("component") == "partial_parse_recovery"]
    assert len(events) == 1
    assert events[0]["rules"] == ["flag-detector", "route-detector"]
    assert events[0]["data_flow_fragments"] == 0


@pytest.mark.parametrize("hinted", _MODES)
def test_a_replay_that_finds_and_skips_nothing_adds_no_event(hinted: bool) -> None:
    # The recovered `var a = 1;` is replayed completely and holds nothing: the detectors' own
    # partial-AST events remain the file's whole disclosure, exactly as before the replay existed.
    result = analyze("var a = 1;" + _BROKEN, hinted=hinted)

    assert result.parse.partial is True
    assert not any("partial-parse" in item.tags for item in result.findings)
    assert not any(event.get("component") == "partial_parse_recovery" for event in result.events)
    assert "partial_ast_authority" in {event.get("reason") for event in result.events}


@pytest.mark.parametrize("hinted", _MODES)
def test_fragment_plan_excludes_the_unparsed_statement_and_splits_runs(hinted: bool) -> None:
    source = "var a = 1;\nvar b = 2;" + _BROKEN + "var c = 3;\n"
    parsed = parse_js(source, language_hint="javascript") if hinted else parse_js(source)

    plan = plan_recovered_fragments(parsed.ast, source)

    assert plan.reason is None
    assert [(item.start_line, item.end_line) for item in plan.fragments] == [(1, 2), (6, 6)]
    assert [source[item.start : item.end] for item in plan.fragments] == [
        "var a = 1;\nvar b = 2;",
        "var c = 3;",
    ]


def test_fragment_plan_refuses_a_complete_or_foreign_ast() -> None:
    source = "var a = 1;" + _BROKEN
    parsed = parse_js(source, language_hint="javascript")

    assert plan_recovered_fragments(parse_js("var a = 1;").ast, "var a = 1;").reason == "complete_parse"
    assert plan_recovered_fragments(parsed.ast, source + " ").reason == "unsealed_coordinates"


def test_masked_source_keeps_every_offset_line_and_column() -> None:
    source = "a();\r\nb(" + chr(0x1F600) + ");" + chr(0x2028) + "c();\nd();"
    start = source.index("c();")

    masked = masked_source(source, start, start + 4)

    assert len(masked) == len(source)
    assert masked[start : start + 4] == "c();"
    assert [i for i, ch in enumerate(masked) if ch in "\r\n" + chr(0x2028)] == [
        i for i, ch in enumerate(source) if ch in "\r\n" + chr(0x2028)
    ]
    assert set(masked) <= {" ", "\r", "\n", chr(0x2028), *"c();"}


def _program(source: str):
    parsed = parse_js(source, language_hint="javascript")
    assert parsed.partial is False
    return parsed.ast


@pytest.mark.parametrize(
    "source",
    [
        "document.body.innerHTML = location.hash;",
        "var x = location.hash; document.body.innerHTML = encodeURIComponent(x);",
        "function show(v) { var el = document.querySelector('#o'); el.innerHTML = v; } show(location.hash);",
        "const { hash } = location; let [a = hash] = [];",
        "try { JSON.parse(name); } catch (error) { console.log(error); }",
        "class View { render() { return this.html(); } }",
        "for (let i = 0; i < 2; i++) { document.write(i); }",
        "(() => { const o = { a: 1 }; return o.a; })();",
    ],
)
def test_self_contained_programs(source: str) -> None:
    assert fragment_is_self_contained(_program(source)) is True


@pytest.mark.parametrize(
    "source",
    [
        "document.body.innerHTML = value;",
        "reset(); document.body.innerHTML = location.hash;",
        "window.reset(); document.body.innerHTML = location.hash;",
        "self.helper.run(location.hash);",
        "this.reset();",
        "with (obj) { a = 1; }",
        "x = location.hash;",
        "$(document.body).html(location.hash);",
        "eval(location.hash);",
        "{ function inner() {} } inner();",
    ],
)
def test_programs_that_can_reach_outside_code_are_not_self_contained(source: str) -> None:
    assert fragment_is_self_contained(_program(source)) is False
