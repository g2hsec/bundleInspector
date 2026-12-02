"""Closed transport and host-slot controls for the original external-cell cases."""

from __future__ import annotations

import json
import re
from dataclasses import replace

import pytest

from tests.test_rules.test_endpoint_exact_cell_integration_authority import (
    _ORIGINAL_CASES,
    _assert_events_are_bounded_and_private,
    _Case,
    _event,
    _expected_runtime_digest,
    _node_runtime_digest,
    _scanner_snapshot,
)

_CONTROL_EVENTS: dict[str, tuple[tuple[str, int], ...]] = {
    'root01': (
        ('ambient_property_read_unresolved', 0),
    ),
    'root02': (
        ('exposed_array_state_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root03': (
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root04': (
        ('ambient_property_read_unresolved', 0),
    ),
    'root05': (
        ('ambient_property_read_unresolved', 0),
    ),
    'root06': (
        ('ambient_property_read_unresolved', 0),
    ),
    'root07': (
        ('scalar_write_value_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root08': (
        ('ambient_property_read_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root09': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root10': (
        ('scalar_write_value_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root11': (
        ('scalar_write_value_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root12': (
        ('ambient_property_write_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root13': (
        ('scalar_write_value_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root14': (
        ('ambient_property_read_unresolved', 0),
        ('member_update_semantics_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root15': (
        ('scalar_write_value_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root18': (
        ('scalar_write_value_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root19': (
        ('scalar_write_value_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root20': (
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
        ('member_update_semantics_unresolved', 0),
    ),
    'root21': (
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
        ('member_update_semantics_unresolved', 0),
    ),
    'root22': (
        ('exposed_array_state_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root23': (
        ('ambient_property_read_unresolved', 0),
        ('escaped_callback_graph_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root24': (
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    'root31': (
        ('callable_summary_semantics_unresolved', 0),
        ('scalar_write_value_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
        ('member_update_semantics_unresolved', 0),
    ),
    'root32': (
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
        ('member_update_semantics_unresolved', 0),
    ),
    'root33': (
        ('ambient_property_read_unresolved', 0),
    ),
    'root34': (
        ('exposed_array_state_unresolved', 0),
        ('ambient_property_read_unresolved', 0),
        ('implicit_coercion_unresolved', 0),
    ),
    "cell07": (("ambient_property_read_unresolved", 0),),
}


def _closed_host_case(case: _Case) -> _Case:
    # Create ordinary own data properties before a setter could consume an
    # assigned callback, and capture the native callee before external reads.
    names = sorted(set(re.findall(r"globalThis\.([A-Za-z]\w*)\s*=(?!=)", case.source)))
    declarations = "".join(
        "Object.defineProperty(globalThis," + json.dumps(name)
        + ",{value:undefined,writable:true,configurable:true});"
        for name in names
    )
    return replace(
        case, source="const observedFetch=fetch;" + declarations
        + case.source.replace("fetch(", "observedFetch("),
    )


_CONTROLS = tuple(
    _closed_host_case(case) for case in _ORIGINAL_CASES
    if case.case_id.split("-")[0] in _CONTROL_EVENTS
)
_CONSERVATIVE_ROWS = {
    "cell07": (("/api/join-a", "medium"), ("/api/join-b", "medium")),
    "root02": (("${dynamic}", "low"),),
    "root08": (("${dynamic}", "low"), ("/api/join-before", "high")),
    # `state.safe` is never written in the file and `state` itself does not escape (the
    # host-callable closure only writes `state.url`), so its declared text is projected
    # at medium confidence; every runtime scenario requests exactly that path.
    "root20": (("${dynamic}", "low"), ("/api/update-safe", "medium")),
    "root21": (("${dynamic}", "low"), ("/api/member-delete-safe", "medium")),
    "root22": (("${dynamic}", "low"), ("${dynamic}", "low")),
    "root34": (("${dynamic}", "low"),),
}


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CONTROLS])
def test_closed_host_slots_preserve_proved_cell_authority(case: _Case) -> None:
    expected_runtime = _expected_runtime_digest(case.scenarios)
    assert _node_runtime_digest(case.source, case.scenarios) == expected_runtime
    assert _node_runtime_digest(case.source, case.scenarios, replace_transport=True) == expected_runtime
    rows, events = _scanner_snapshot(case.source)
    prefix = case.case_id.split("-")[0]
    expected = _CONSERVATIVE_ROWS.get(prefix, case.expected_endpoints)
    assert rows == tuple(sorted(expected))
    assert events == tuple(_event(reason, limit) for reason, limit in _CONTROL_EVENTS[prefix])
    _assert_events_are_bounded_and_private(case.case_id, case.source, events)


@pytest.mark.parametrize("case", [
    pytest.param(case, id=case.case_id) for case in _ORIGINAL_CASES
    if case.case_id.startswith("root") or case.case_id.startswith("cell07-")
])
def test_original_host_operation_can_replace_transport(case: _Case) -> None:
    # The runtime registry/callback actions and thrown completions are unchanged.
    empty_requests = tuple(replace(scenario, requests=()) for scenario in case.scenarios)
    assert _node_runtime_digest(case.source, case.scenarios, replace_transport=True) == (
        _expected_runtime_digest(empty_requests)
    )


def test_small_generator_capture_preserves_its_retired_lexical_owner() -> None:
    source = (
        'let target="/api/outer-canary";let make;'
        '{let target="/api/generator-limit";make=function*(){'
        'void [globalThis,globalThis];yield 0;fetch(target)}}'
        '{const it=make();it.next();it.next()}'
    )
    original = next(case for case in _ORIGINAL_CASES if case.case_id == "cell09-generator-exact-4096")
    assert _node_runtime_digest(source, original.scenarios) == _expected_runtime_digest(original.scenarios)
    assert _scanner_snapshot(source) == ((("/api/generator-limit", "high"),), ())
