"""Call-recursion keys must retain graph semantics without expanding every path."""

from __future__ import annotations

from collections import Counter
from copy import deepcopy
from dataclasses import replace
from typing import Any

import pytest

from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.detectors import endpoints as module


def _interpreter() -> module._FlowCallableWriteInterpreter:
    return module._FlowCallableWriteInterpreter(module.EndpointDetector(), {})


def _key(
    interpreter: module._FlowCallableWriteInterpreter,
    closure: module._FlowSummaryCallable,
    state: module._FlowSummaryState,
    arguments: tuple[module._FlowSummaryValue, ...] = (),
    *,
    this_value: module._FlowSummaryValue | None = None,
) -> tuple[Any, ...]:
    builder = getattr(interpreter, "_call_state_key", None)
    if builder is not None:
        return builder(closure, list(arguments), state, this_value=this_value)
    # Exercise the former implementation on the same graph: a pre-fix failure
    # must identify excessive traversal, rather than merely a missing method.
    return (
        tuple(interpreter._value_key(argument, state) for argument in arguments),
        interpreter._captured_state_key(closure, state),
    )


class _CountedStore(dict):
    def __init__(self, values: dict, limit: int) -> None:
        super().__init__(values)
        self.lookups: Counter[int] = Counter()
        self.limit = limit

    def get(self, key: int, default: Any = None) -> Any:
        self.lookups[key] += 1
        assert self.lookups.total() <= self.limit, (
            "call key repeatedly expanded shared graph paths: "
            f"more than {self.limit} state lookups"
        )
        return super().get(key, default)


def _shared_graph(
    siblings: int,
) -> tuple[module._FlowSummaryCallable, module._FlowSummaryState]:
    scopes = (
        tuple((f"sibling{index}", index) for index in range(1, siblings + 1))
        + (("box", siblings + 1), ("mapped", siblings + 2)),
    )
    closures = [module._FlowSummaryCallable(index, scopes) for index in range(1, siblings + 1)]
    cells = {
        index: module._FlowSummaryBinding(
            "local", module._FlowSummaryValue("callable", callables=(closure,))
        )
        for index, closure in enumerate(closures, start=1)
    }
    box = module._FlowSummaryValue("object", aggregate_id=1)
    cells[siblings + 1] = module._FlowSummaryBinding("local", box)
    cells[siblings + 2] = module._FlowSummaryBinding(
        "local", module._FlowSummaryValue("number", scalar=1)
    )
    aggregate = module._FlowSummaryAggregate(
        "object",
        properties=(
            ("self", module._FlowSummaryProperty(value=box)),
            ("mapped", module._FlowSummaryProperty(mapped_cell=siblings + 2)),
        ),
    )
    return closures[0], module._FlowSummaryState([dict(scopes[0])], cells, {1: aggregate})


def _assert_bounded_tuple_work(key: tuple[Any, ...], limit: int) -> None:
    # Count repeated tuple occurrences too: Python tuple hash/equality visits
    # them again even when they share a Python object identity.
    pending: list[Any] = [key]
    visits = 0
    while pending:
        item = pending.pop()
        visits += 1
        assert visits <= limit, "call key retained an exponentially expanded tuple tree"
        if isinstance(item, tuple):
            pending.extend(item)


@pytest.mark.parametrize("siblings", [5, 10])
def test_shared_closure_graph_has_bounded_build_and_comparison_work(siblings: int) -> None:
    closure, state = _shared_graph(siblings)
    limit = 4 * len(state.cells) ** 2
    cells = _CountedStore(state.cells, limit)
    aggregates = _CountedStore(state.aggregates, limit)
    state.cells = cells
    state.aggregates = aggregates
    interpreter = _interpreter()

    first = _key(interpreter, closure, state)
    assert set(cells.lookups) == set(state.cells)
    assert set(aggregates.lookups) == set(state.aggregates)
    _assert_bounded_tuple_work(first, 128 * len(state.cells) ** 2)
    second = _key(interpreter, closure, interpreter._clone_state(state))

    assert first == second
    assert hash(first) == hash(second)
    assert not interpreter.budget_reported
    assert not interpreter.unknown_free_write


def _transitive_graph() -> tuple[module._FlowSummaryCallable, module._FlowSummaryState]:
    root = module._FlowSummaryCallable(100, ((("helper", 1),),))
    helper = module._FlowSummaryCallable(200, ((("primitive", 2), ("box", 3)),))
    state = module._FlowSummaryState(
        [{"helper": 1}],
        {
            1: module._FlowSummaryBinding(
                "local", module._FlowSummaryValue("callable", callables=(helper,))
            ),
            2: module._FlowSummaryBinding("local", module._FlowSummaryValue("number", scalar=1)),
            3: module._FlowSummaryBinding(
                "local", module._FlowSummaryValue("object", aggregate_id=10)
            ),
            4: module._FlowSummaryBinding("local", module._FlowSummaryValue("string", scalar="a")),
        },
        {
            10: module._FlowSummaryAggregate(
                "object",
                properties=(
                    ("data", module._FlowSummaryProperty(value=module._FlowSummaryValue("null"))),
                    ("mapped", module._FlowSummaryProperty(mapped_cell=4)),
                ),
            )
        },
    )
    return root, state


@pytest.mark.parametrize("cell_id", [2, 4], ids=["transitive-capture", "mapped-descriptor-cell"])
def test_reachable_cell_value_changes_call_key(cell_id: int) -> None:
    closure, state = _transitive_graph()
    interpreter = _interpreter()
    before = _key(interpreter, closure, state)
    state.cells[cell_id] = replace(
        state.cells[cell_id], value=module._FlowSummaryValue("string", scalar="changed")
    )
    assert _key(interpreter, closure, state) != before


@pytest.mark.parametrize("field", ["initialized", "mutable"])
def test_captured_binding_flags_change_call_key(field: str) -> None:
    closure, state = _transitive_graph()
    interpreter = _interpreter()
    before = _key(interpreter, closure, state)
    state.cells[2] = replace(state.cells[2], **{field: False})
    assert _key(interpreter, closure, state) != before


@pytest.mark.parametrize("field", ["value", "getter", "setter", "mapped_cell", "present"])
def test_reachable_aggregate_descriptor_changes_call_key_without_version_bump(field: str) -> None:
    closure, state = _transitive_graph()
    interpreter = _interpreter()
    before = _key(interpreter, closure, state)
    aggregate = state.aggregates[10]
    name, descriptor = aggregate.properties[0]
    changed = {"mapped_cell": 2, "present": False}.get(
        field, module._FlowSummaryValue("string", scalar="changed")
    )
    state.aggregates[10] = replace(
        aggregate,
        properties=((name, replace(descriptor, **{field: changed})), *aggregate.properties[1:]),
    )
    assert state.aggregates[10].version == aggregate.version
    assert _key(interpreter, closure, state) != before


@pytest.mark.parametrize(
    ("field", "changed"),
    [
        ("prebound_arguments", (module._FlowSummaryValue("number", scalar=2),)),
        ("lexical_this", module._FlowSummaryValue("string", scalar="receiver")),
        ("strict", True),
        ("constructible", False),
        ("self_name", "recursiveName"),
    ],
)
@pytest.mark.parametrize("location", ["root", "recursive-occurrence"])
def test_callable_metadata_is_retained_at_every_occurrence(
    field: str, changed: Any, location: str
) -> None:
    closure, state = _transitive_graph()
    # The inner callable has the same AST/capture identity as the outer one.
    # A cycle marker may stop expanding its cells, but must retain its metadata.
    outer = module._FlowSummaryCallable(200, ((("inner", 2),),))
    state.cells[1] = replace(
        state.cells[1], value=module._FlowSummaryValue("callable", callables=(outer,))
    )
    state.cells[2] = replace(
        state.cells[2], value=module._FlowSummaryValue("callable", callables=(outer,))
    )
    interpreter = _interpreter()
    before = _key(interpreter, closure, state)
    if location == "root":
        closure = replace(closure, **{field: changed})
    else:
        inner = replace(outer, **{field: changed})
        state.cells[2] = replace(
            state.cells[2], value=module._FlowSummaryValue("callable", callables=(inner,))
        )
    assert _key(interpreter, closure, state) != before


def test_argument_changes_call_key_and_fresh_equal_values_preserve_it() -> None:
    closure, state = _transitive_graph()
    interpreter = _interpreter()
    argument = module._FlowSummaryValue(
        "array", elements=(module._FlowSummaryValue("string", scalar="argument"),)
    )
    before = _key(interpreter, closure, state, (argument,))
    fresh_closure, fresh_state, fresh_argument = deepcopy((closure, state, argument))
    assert fresh_state.cells[1].value is not state.cells[1].value
    assert fresh_argument is not argument
    assert _key(interpreter, fresh_closure, fresh_state, (fresh_argument,)) == before
    changed = replace(argument, elements=(module._FlowSummaryValue("string", scalar="changed"),))
    assert _key(interpreter, closure, state, (changed,)) != before


def test_equal_immutable_arguments_do_not_depend_on_python_aliases() -> None:
    closure, state = _transitive_graph()
    interpreter = _interpreter()
    shared = module._FlowSummaryValue("string", scalar="same")
    before = _key(interpreter, closure, state, (shared, shared))
    fresh = tuple(module._FlowSummaryValue("string", scalar="same") for _ in range(2))
    assert fresh[0] is not fresh[1]
    assert _key(interpreter, closure, state, fresh) == before


def test_dynamic_this_value_changes_call_key() -> None:
    closure, state = _transitive_graph()
    interpreter = _interpreter()
    before = _key(
        interpreter, closure, state, this_value=module._FlowSummaryValue("string", scalar="first")
    )
    changed = _key(
        interpreter, closure, state, this_value=module._FlowSummaryValue("string", scalar="second")
    )
    assert changed != before


def test_finite_deep_aggregate_graph_keeps_deepest_value_without_exhaustion() -> None:
    closure = module._FlowSummaryCallable(100, ((("box", 1),),))
    state = module._FlowSummaryState(
        [{"box": 1}],
        {1: module._FlowSummaryBinding("local", module._FlowSummaryValue("object", aggregate_id=1))},
        {},
    )
    for aggregate_id in range(1, 41):
        value = (
            module._FlowSummaryValue("object", aggregate_id=aggregate_id + 1)
            if aggregate_id < 40
            else module._FlowSummaryValue("string", scalar="deepest")
        )
        state.aggregates[aggregate_id] = module._FlowSummaryAggregate(
            "object", properties=(("next", module._FlowSummaryProperty(value=value)),)
        )
    interpreter = _interpreter()
    before = _key(interpreter, closure, state)
    assert not interpreter.budget_reported
    assert not interpreter.unknown_free_write
    state.aggregates[40] = replace(
        state.aggregates[40],
        properties=(("next", module._FlowSummaryProperty(value=module._FlowSummaryValue("null"))),),
    )
    assert _key(interpreter, closure, state) != before
    assert not interpreter.budget_reported


def test_unreachable_cells_aggregates_and_heap_version_do_not_change_call_key() -> None:
    closure, state = _transitive_graph()
    interpreter = _interpreter()
    before = _key(interpreter, closure, state)
    state.cells[99] = module._FlowSummaryBinding(
        "local", module._FlowSummaryValue("object", aggregate_id=99)
    )
    state.aggregates[99] = module._FlowSummaryAggregate("array", version=400)
    state.scopes.append({"unrelated": 99})
    state.heap_version += 1
    assert _key(interpreter, closure, state) == before


@pytest.mark.parametrize(
    ("body", "expected_writes"),
    [
        (
            "function recur(n){if(n===0){outside=1;return}recur(n-1)}recur(3);",
            {"outside"},
        ),
        (
            "let n=3;function recur(){if(n===0){outside=1;return}n--;recur()}recur();",
            {"outside"},
        ),
        ("function recur(){recur();outside=1}recur();", set()),
    ],
    ids=["finite-arguments", "finite-captured-state", "unchanged-recursive-state"],
)
def test_call_keys_distinguish_finite_progress_from_recursion(
    body: str, expected_writes: set[str]
) -> None:
    parsed = parse_js(f"function entry(){{{body}}}")
    assert parsed.success and parsed.ast is not None
    interpreter = module._FlowCallableWriteInterpreter(
        module.EndpointDetector(), parsed.ast["body"][0]
    )
    summary = interpreter.run()
    assert summary.free_writes == expected_writes
    assert not summary.unknown_free_write
    assert not summary.unknown_parameter_write
    assert not interpreter.budget_reported
