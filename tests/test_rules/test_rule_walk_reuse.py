"""Work the rule walks no longer repeat must not change a result or a work charge.

A join of taint environments passes on the entries every branch still shares, a statement list hands
its only path to the next statement without copying it, and the recursion key of a summarized call
is built when a second call of the same function needs it.
"""

from __future__ import annotations

import random
from typing import Any

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints, taint
from tests.fixtures.fixa4_differential import trace_walk
from tests.test_rules.test_fixa4_walk_identity import HOSTILE_SHAPES

_NATIVE = {
    ("web-global-ajax", "$"): lambda walk: walk._ajax_native_marker("$", 0),
    ("web-global-event-constructor", "Event"): lambda _walk: {
        "label": taint._EVENT_CONSTRUCTOR_REF, "name": "Event", "line": 0,
    },
    ("web-global-xhr-constructor", "XMLHttpRequest"): lambda _walk: {
        "label": taint._XHR_CONSTRUCTOR_REF, "name": "XMLHttpRequest", "line": 0,
    },
    ("web-xhr-method", 0, "x", "open"): lambda _walk: {
        "label": taint._XHR_METHOD_REF, "method": "open", "receiver_root": (0, "x"), "line": 0,
    },
}


def _environments(seed: int) -> tuple[taint.TaintFlowDetector, list[dict[Any, Any]]]:
    choose = random.Random(seed)
    walk = taint.TaintFlowDetector()
    source = "var a = location.hash;"  # one analysis sets the walk's budgets up
    list(walk.match(
        build_ir(parse_js(source).ast, "a.js", "h"),
        AnalysisContext(file_url="a.js", file_hash="h", source_content=source),
    ))
    walk._env_work = 0
    values: list[Any] = [
        {"label": "location.hash", "line": 1},
        {"label": "location.hash", "line": 1, "approx": True},
        {"label": "document.cookie", "line": 2, "conditions": {("truthy", (0, "a")): True}},
        {"label": "document.cookie", "line": 2, "conditions": {}},
        {"label": taint._CLEAN_VALUE, "line": 3},
        {"label": taint._CONST_VALUE, "value": "x", "line": 4},
        None,
    ]
    base: dict[Any, Any] = {(0, f"n{index}"): choose.choice(values) for index in range(12)}
    base.update({("heap", 0, f"h{index}", "p"): choose.choice(values) for index in range(6)})
    base[taint._STATIC_EVAL_ABSTAIN_KEY] = {"label": taint._CLEAN_VALUE, "line": 9}
    base["plain"] = {"label": "location.hash", "line": 5}
    for slot, native in _NATIVE.items():
        if choose.random() < 0.6:
            base[slot] = {**native(walk), "line": 7} if choose.random() < 0.5 else {
                "label": taint._CLEAN_VALUE, "line": 7,
            }
    branches = []
    for _ in range(choose.randint(1, 4)):
        branch = dict(base)
        for key in list(branch):
            change = choose.random()
            if change < 0.15:
                del branch[key]
            elif change < 0.3:
                branch[key] = choose.choice(values)
        if choose.random() < 0.5:
            branch[(1, f"new{choose.randint(0, 2)}")] = choose.choice(values)
        branches.append(branch)
    return walk, branches


@pytest.mark.parametrize("seed", range(150))
def test_a_join_of_shared_entries_equals_the_join_of_their_copies(seed: int) -> None:
    walk, branches = _environments(seed)
    apart = [
        {key: dict(value) if isinstance(value, dict) else value for key, value in branch.items()}
        for branch in branches
    ]
    before = [dict(branch) for branch in branches]
    joined: dict[Any, Any] = {}
    walk._merge_env(joined, *branches)
    charged = walk._env_work
    expected: dict[Any, Any] = {}
    walk._merge_env(expected, *apart)
    assert joined == expected
    assert walk._env_work == 2 * charged
    assert branches == before


@pytest.mark.parametrize("name", sorted(HOSTILE_SHAPES))
def test_handing_a_path_on_charges_and_finds_what_copying_it_does(
    name: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    handed = trace_walk(HOSTILE_SHAPES[name])
    copies = 0

    def copy(self: endpoints.EndpointDetector, leaving: endpoints._FlowStatementExit) -> Any:
        nonlocal copies
        copies += 1
        return self._flow_clone_env(leaving.env)

    monkeypatch.setattr(endpoints.EndpointDetector, "_flow_take_exit_env", copy)
    assert trace_walk(HOSTILE_SHAPES[name]) == handed
    assert copies


def test_a_straight_run_of_statements_copies_its_state_a_fixed_number_of_times(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def copies(statements: int) -> int:
        count = 0
        native = endpoints._clone_flow_graph

        def counted(value: Any) -> Any:
            nonlocal count
            count += 1
            return native(value)

        with monkeypatch.context() as patch:
            patch.setattr(endpoints, "_clone_flow_graph", counted)
            patch.setattr(endpoints.EndpointDetector, "_FLOW_JOIN_NATIVE_CLONE_GRAPH", staticmethod(counted))
            trace_walk("var a = {b: 1};\n" + "a.b = 2;\n" * statements)
        return count

    per_statement = (copies(60) - copies(20)) / 40
    # Before: one more copy to start the statement and one more to publish its only exit.
    assert per_statement <= 5


def _summary(source: str, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, int]:
    keys = 0
    native = endpoints._FlowCallableWriteInterpreter._call_state_key

    def counted(self: Any, *args: Any, **kwargs: Any) -> Any:
        nonlocal keys
        keys += 1
        return native(self, *args, **kwargs)

    function = parse_js(source).ast["body"][0]
    with monkeypatch.context() as patch:
        patch.setattr(endpoints._FlowCallableWriteInterpreter, "_call_state_key", counted)
        summary = endpoints._FlowCallableWriteInterpreter(endpoints.EndpointDetector(), function).run()
    return summary, keys


def test_only_a_repeated_call_of_a_function_builds_a_recursion_key(monkeypatch: pytest.MonkeyPatch) -> None:
    plain, keys = _summary(
        "function f(p) { function a() { p = 1; } function b() { a(); } b(); known(1); }", monkeypatch,
    )
    assert plain.parameter_writes == {"p"} and keys == 0
    recursive, keys = _summary(
        "function f(p) { function a(n) { if (n) { p = 1; a(n); } } a(window.x); }", monkeypatch,
    )
    assert recursive.parameter_writes == {"p"} and keys > 0


def test_the_key_of_a_running_call_describes_the_state_at_its_start() -> None:
    interpreter = endpoints._FlowCallableWriteInterpreter(endpoints.EndpointDetector(), {})
    closure = endpoints._FlowSummaryCallable(1, ((("x", 1),),))
    number = endpoints._FlowSummaryValue("number", 1)
    state = endpoints._FlowSummaryState([{"x": 1}], {1: endpoints._FlowSummaryBinding("local", number)}, {})
    call = endpoints._FlowSummaryCall(closure, [], interpreter._clone_state(state), interpreter._UNDEFINED)
    at_start = interpreter._call_state_key(closure, [], state, this_value=interpreter._UNDEFINED)
    state.cells[1] = endpoints._FlowSummaryBinding("local", endpoints._FlowSummaryValue("number", 2))
    assert call.key(interpreter) == at_start
    assert interpreter._call_state_key(closure, [], state, this_value=interpreter._UNDEFINED) != at_start
