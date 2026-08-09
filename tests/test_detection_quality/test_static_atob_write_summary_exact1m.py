"""Resource-safe sparse-array and callback-graph boundary regressions."""

from __future__ import annotations

import ctypes
import hashlib
import json
import os
import queue
import signal
import subprocess
import sys
import threading
import time
import tracemalloc
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path
from typing import Any, NamedTuple, TypeVar

import pytest

from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from bundleInspector.rules.detectors.public_config import public_static_analysis

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SRC_ROOT = _REPO_ROOT / "src"
_WORKER_FLAG = "--exact1m-worker"
_WORKER_GATE = "EXACT1M-GO"
_WORKER_LAUNCHER = (
    "import sys\n"
    "gate=sys.stdin.readline()\n"
    f"if gate != {_WORKER_GATE!r}+'\\n': raise SystemExit(97)\n"
    "script,flag,case,mode=sys.argv[1:5]\n"
    "if mode=='ready-timeout':\n import time;time.sleep(60);raise SystemExit(91)\n"
    "if mode=='ready-eof': raise SystemExit(92)\n"
    "if mode=='ready-malformed': print('{',flush=True);raise SystemExit(93)\n"
    "if mode=='ready-invalid': print('{}',flush=True);raise SystemExit(94)\n"
    "if mode=='result-malformed':\n"
    ' print(\'{"ready":true,"peak_before":0}\',flush=True)\n'
    " print('{',flush=True)\n"
    " raise SystemExit(0)\n"
    "if mode=='result-timeout':\n"
    ' print(\'{"ready":true,"peak_before":0}\',flush=True)\n'
    " import time;time.sleep(60);raise SystemExit(95)\n"
    "sys.argv=[script,flag,case]\n"
    "import runpy\n"
    "runpy.run_path(script,run_name='__main__')\n"
)

_DIRECT_WALL_LIMIT_S = 0.25
_DIRECT_PEAK_LIMIT_BYTES = 2 * 1024 * 1024
_CALLBACK_WALL_LIMIT_S = 1.0
_CALLBACK_PEAK_LIMIT_BYTES = 8 * 1024 * 1024
_SUBPROCESS_IMPORT_TIMEOUT_S = 10.0
_SUBPROCESS_WALL_LIMIT_S = 3.0
_SUBPROCESS_RSS_DELTA_LIMIT_BYTES = 64 * 1024 * 1024
_SPARSE_ENTRY_LIMIT = 4096

_LIVE_ENDPOINT = "/api/live"
_DECODED = "/api/admin-export"
_DYNAMIC = "${dynamic}"
_ENCODED = "L2FwaS9hZG1pbi1leHBvcnQ="
_CANONICAL_DESIGN_BYTES = 3030
_CANONICAL_DESIGN_SHA256 = "159A8B94FA32DD5B152C642DF7408AD86700FAD7D68E1802192BC6184F5829A0"
_PUBLIC_PAIR_CANONICAL_BYTES = 1575
_PUBLIC_PAIR_CANONICAL_SHA256 = "EF5D475CFE879B10A455AEBFE2DDD5349D033D3244A6CCAAAD4072177D35B890"


class _Case(NamedTuple):
    case_id: str
    fixture: str
    current_pass: bool


class _PublicPair(NamedTuple):
    target: str
    control: str
    target_endpoints: tuple[tuple[str, str], ...]
    control_endpoints: tuple[tuple[str, str], ...]
    node_flags: tuple[bool | None, ...]


# This order and these design strings were frozen before materialization.
_CASES = (
    _Case(
        "exact1m-key-p01-legacy-canonical-boundaries",
        "private:_flow_array_index(0,4294967294)->(0,4294967294)",
        True,
    ),
    _Case(
        "exact1m-key-p02-legacy-noncanonical-boundaries",
        "private:_flow_array_index(empty,-1,01,4294967295,arabic-1)->None",
        True,
    ),
    _Case(
        "exact1m-key-r01-legacy-unicode-digit-safe",
        r"private:_flow_array_index(\u00b2,\u0661)->None,no-exception",
        False,
    ),
    _Case(
        "exact1m-key-r02-legacy-4301-digit-safe",
        "private:_flow_array_index(9*4301)->None,no-exception",
        False,
    ),
    _Case(
        "exact1m-key-r03-summary-noncanonical-properties",
        r"private:summary.write keys=01,\u0661,\u00b2 as ordinary-properties",
        False,
    ),
    _Case(
        "exact1m-key-r04-summary-4301-digit-property",
        "private:summary.write key=9*4301 as ordinary-property",
        False,
    ),
    _Case(
        "exact1m-summary-p01-high-missing-read",
        "private:summary.read empty-array[1000000000]->undefined,O(1)",
        True,
    ),
    _Case(
        "exact1m-summary-r01-high-sparse-write",
        "private:summary.write/read array[1000000000]=marker,O(1),no-event",
        False,
    ),
    _Case(
        "exact1m-summary-r02-high-tail-delete",
        "private:summary.delete lazy-tail[1000000000],tombstone,O(1),no-event",
        False,
    ),
    _Case(
        "exact1m-summary-p02-entry-cap-4096",
        "private:summary indexed-descriptors=4096 exact,no-event",
        True,
    ),
    _Case(
        "exact1m-summary-g01-entry-cap-4097",
        "private:summary indexed-descriptors=4097 fail-closed,event-limit4096",
        False,
    ),
    _Case(
        "exact1m-summary-r03-max-index-sparse",
        "private:summary array[4294967294]=marker exact;4294967295 ordinary",
        False,
    ),
    _Case(
        "exact1m-array-r01-high-sparse-write-read",
        "public:const a=[];a[1000000000]=0;void a[1000000000];fetch(/api/live)",
        False,
    ),
    _Case(
        "exact1m-array-r02-high-existing-delete",
        "public:const a=[];a[1000000000]=0;delete a[1000000000];fetch(/api/live)",
        False,
    ),
    _Case(
        "exact1m-array-r03-high-length-extend",
        "public:const a=[];a.length=1000000001;fetch(/api/live)",
        False,
    ),
    _Case(
        "exact1m-array-r04-high-define-data",
        "public:Object.defineProperty([],1000000000,{value:0});fetch(/api/live)",
        False,
    ),
    _Case(
        "exact1m-array-r05-high-define-getter",
        "public:Object.defineProperty([],1000000000,{get(){return 0}});fetch(/api/live)",
        False,
    ),
    _Case(
        "exact1m-array-r06-high-length-descriptor",
        'public:Object.defineProperty([],"length",{value:1000000001});fetch(/api/live)',
        False,
    ),
    _Case(
        "exact1m-array-r07-high-truncate",
        "public:a[1000000000]=0;a.length=0;fetch(/api/live)",
        False,
    ),
    _Case(
        "exact1m-array-r08-high-freeze-seal",
        "public:freeze/seal two arrays each with index1000000000;fetch(/api/live)",
        False,
    ),
    _Case(
        "exact1m-array-r09-high-branch-join",
        "public:flag?a[1000000000]=0:a[999999999]=0;fetch(/api/live)",
        False,
    ),
    _Case(
        "exact1m-array-g01-entry-cap-4096-4097",
        "private:legacy stored-indexed-nodes N=4096 exact,N+1 fail-closed event",
        False,
    ),
    _Case(
        "exact1m-callback-p01-depth-4096",
        "private:callback graph chain work=4096 exact one callback,no-event",
        False,
    ),
    _Case(
        "exact1m-callback-g01-depth-4097",
        "private:callback graph chain work=4097 fail-closed,event-limit4096",
        False,
    ),
    _Case(
        "exact1m-callback-p02-width-4096",
        "private:callback graph width=4096 exact,no-event",
        True,
    ),
    _Case(
        "exact1m-callback-g02-width-4097",
        "private:callback graph width=4097 fail-closed,event-limit4096",
        False,
    ),
    _Case(
        "exact1m-callback-p03-cycle",
        "private:callback graph self-cycle+callback exact once,no-event",
        True,
    ),
    _Case(
        "exact1m-callback-r01-diamond-20",
        "private:callback graph shared-diamond depth=20 exact callback once,bounded",
        False,
    ),
)

_CURRENT_PASS_IDS = frozenset(case.case_id for case in _CASES if case.current_pass)
_CURRENT_FAIL_IDS = frozenset(case.case_id for case in _CASES if not case.current_pass)


def _callable_event(limit: int = _SPARSE_ENTRY_LIMIT) -> dict[str, object]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "callable_summary_budget_exhausted",
        "partial_results": True,
        "limit": limit,
    }


def _legacy_event() -> dict[str, object]:
    return {
        "component": "endpoint_detector",
        "rule_id": "endpoint-detector",
        "phase": "http_provenance",
        "reason": "provenance_budget_exhausted",
        "partial_results": True,
        "limit": _SPARSE_ENTRY_LIMIT,
    }


def _context() -> AnalysisContext:
    return AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content="",
    )


def _events(context: AnalysisContext) -> list[dict[str, object]]:
    return [
        dict(event)
        for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict)
    ]


def _detector_with_context() -> tuple[EndpointDetector, AnalysisContext]:
    detector = EndpointDetector()
    context = _context()
    detector._analysis_context = context
    return detector, context


def _summary_interpreter() -> tuple[Any, Any, AnalysisContext]:
    detector, context = _detector_with_context()
    function_node = {
        "type": "FunctionExpression",
        "params": [],
        "body": {"type": "BlockStatement", "body": []},
    }
    interpreter = endpoint_module._FlowCallableWriteInterpreter(detector, function_node)
    state = endpoint_module._FlowSummaryState([{}], {}, {})
    return interpreter, state, context


class _DenseExpansion(RuntimeError):
    pass


class _GuardedListMeta(type):
    def __instancecheck__(cls, instance: object) -> bool:
        return isinstance(instance, list)


class _GuardedList(list[Any], metaclass=_GuardedListMeta):
    """Abort a regression after bounded evidence of dense materialization."""

    def append(self, value: Any) -> None:
        if len(self) >= _SPARSE_ENTRY_LIMIT:
            raise _DenseExpansion(f"dense append at {_SPARSE_ENTRY_LIMIT}")
        super().append(value)

    def extend(self, values: Any) -> None:
        for value in values:
            self.append(value)

    def insert(self, index: int, value: Any) -> None:
        if len(self) >= _SPARSE_ENTRY_LIMIT:
            raise _DenseExpansion(f"dense insert at {_SPARSE_ENTRY_LIMIT}")
        super().insert(index, value)


@contextmanager
def _guard_summary_list_materialization() -> Iterator[None]:
    had_override = hasattr(endpoint_module, "list")
    previous = getattr(endpoint_module, "list", None)
    endpoint_module.list = _GuardedList
    try:
        yield
    finally:
        if had_override:
            endpoint_module.list = previous
        else:
            delattr(endpoint_module, "list")


_T = TypeVar("_T")


def _measure_direct(
    action: Callable[[], _T],
    *,
    wall_limit_s: float = _DIRECT_WALL_LIMIT_S,
    peak_limit_bytes: int = _DIRECT_PEAK_LIMIT_BYTES,
) -> _T:
    tracemalloc.start()
    started = time.perf_counter()
    try:
        result = action()
        elapsed = time.perf_counter() - started
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert elapsed <= wall_limit_s
    assert peak <= peak_limit_bytes
    return result


def _single_summary_exit(exits: list[Any]) -> Any:
    assert len(exits) == 1
    assert exits[0].outcome == "normal"
    return exits[0]


def _summary_array(size: int = 0) -> tuple[Any, Any, Any, AnalysisContext]:
    interpreter, state, context = _summary_interpreter()
    literal = {"type": "Literal", "value": 0}
    expression = {"type": "ArrayExpression", "elements": [literal] * size}
    exit_state = _single_summary_exit(interpreter._eval_array(expression, state, depth=0))
    assert exit_state.value.kind == "array"
    return interpreter, exit_state.value, exit_state.state, context


def _summary_write(
    interpreter: Any,
    owner: Any,
    state: Any,
    name: str,
    value: Any,
) -> Any:
    return _single_summary_exit(interpreter._write_member(owner, name, value, state, depth=0)).state


def _summary_read(interpreter: Any, owner: Any, state: Any, name: str) -> Any:
    return _single_summary_exit(interpreter._read_member(owner, name, state, depth=0)).value


def _summary_key_properties() -> None:
    interpreter, owner, state, context = _summary_array()
    keys = ("01", "\u0661", "\u00b2")
    markers = [endpoint_module._FlowSummaryValue("string", key) for key in keys]

    def action() -> Any:
        current = state
        for key, marker in zip(keys, markers, strict=True):
            current = _summary_write(interpreter, owner, current, key, marker)
        return current

    final_state = _measure_direct(action)
    assert [_summary_read(interpreter, owner, final_state, key) for key in keys] == markers
    assert _summary_read(interpreter, owner, final_state, "1").kind == "undefined"
    assert _summary_read(interpreter, owner, final_state, "length").scalar == 0
    assert _events(context) == []


def _summary_long_key_property() -> None:
    key = "9" * 4301
    interpreter, owner, state, context = _summary_array()
    marker = endpoint_module._FlowSummaryValue("string", "marker")
    final_state = _measure_direct(lambda: _summary_write(interpreter, owner, state, key, marker))
    assert _summary_read(interpreter, owner, final_state, key) == marker
    assert _summary_read(interpreter, owner, final_state, "length").scalar == 0
    assert _events(context) == []


def _summary_high_missing_read() -> None:
    interpreter, owner, state, context = _summary_array()
    value = _measure_direct(lambda: _summary_read(interpreter, owner, state, "1000000000"))
    assert value.kind == "undefined"
    assert _summary_read(interpreter, owner, state, "length").scalar == 0
    assert _events(context) == []


def _summary_high_sparse_write() -> None:
    interpreter, owner, state, context = _summary_array()
    marker = endpoint_module._FlowSummaryValue("string", "marker")

    def action() -> Any:
        with _guard_summary_list_materialization():
            return _summary_write(interpreter, owner, state, "1000000000", marker)

    final_state = _measure_direct(action)
    assert _summary_read(interpreter, owner, final_state, "1000000000") == marker
    assert _summary_read(interpreter, owner, final_state, "length").scalar == 1000000001
    assert _events(context) == []


def _summary_entry_cap(*, over: bool) -> None:
    initial_count = _SPARSE_ENTRY_LIMIT if over else _SPARSE_ENTRY_LIMIT - 1
    interpreter, owner, state, context = _measure_direct(lambda: _summary_array(initial_count))
    marker = endpoint_module._FlowSummaryValue("string", "boundary")

    def action() -> Any:
        with _guard_summary_list_materialization():
            return _summary_write(interpreter, owner, state, str(initial_count), marker)

    final_state = _measure_direct(action)
    if over:
        assert interpreter.unknown_free_write
        assert _events(context) == [_callable_event()]
    else:
        assert _summary_read(interpreter, owner, final_state, str(initial_count)) == marker
        assert _summary_read(interpreter, owner, final_state, "length").scalar == 4096
        assert _events(context) == []


def _summary_max_index_sparse() -> None:
    interpreter, owner, state, context = _summary_array()
    indexed = endpoint_module._FlowSummaryValue("string", "indexed")
    ordinary = endpoint_module._FlowSummaryValue("string", "ordinary")

    def action() -> Any:
        with _guard_summary_list_materialization():
            current = _summary_write(interpreter, owner, state, "4294967294", indexed)
            return _summary_write(interpreter, owner, current, "4294967295", ordinary)

    final_state = _measure_direct(action)
    assert _summary_read(interpreter, owner, final_state, "4294967294") == indexed
    assert _summary_read(interpreter, owner, final_state, "4294967295") == ordinary
    assert _summary_read(interpreter, owner, final_state, "length").scalar == 4294967295
    assert _events(context) == []


def _legacy_array(detector: EndpointDetector, size: int) -> dict[str, Any]:
    explicit_value = detector._flow_static_number(0)
    return detector._flow_static_array(
        {"type": "ArrayExpression", "elements": []},
        [explicit_value] * size,
    )


def _legacy_member(detector: EndpointDetector, array: dict[str, Any], name: str) -> dict[str, Any]:
    return detector._flow_member_binding(
        {"type": "MemberExpression", "computed": True},
        array,
        [],
        {},
        depth=0,
        captured_name=name,
    )


def _legacy_entry_cap() -> None:
    detector, context = _detector_with_context()
    value = detector._flow_static_number(7)
    under = _legacy_array(detector, _SPARSE_ENTRY_LIMIT - 1)
    over = _legacy_array(detector, _SPARSE_ENTRY_LIMIT)
    under_state = under.get("state")
    over_state = over.get("state")
    assert isinstance(under_state, dict)
    assert isinstance(over_state, dict)

    def action() -> None:
        detector._flow_write_array_member(
            under_state,
            str(_SPARSE_ENTRY_LIMIT - 1),
            value,
            guaranteed=True,
            delete=False,
        )
        assert (
            detector._flow_static_value(
                _legacy_member(detector, under, str(_SPARSE_ENTRY_LIMIT - 1))
            )
            == 7
        )
        assert detector._flow_static_value(_legacy_member(detector, under, "length")) == 4096
        assert _events(context) == []
        detector._flow_write_array_member(
            over_state,
            str(_SPARSE_ENTRY_LIMIT),
            value,
            guaranteed=True,
            delete=False,
        )

    _measure_direct(action)
    assert (
        detector._flow_static_value(_legacy_member(detector, over, str(_SPARSE_ENTRY_LIMIT)))
        is None
    )
    assert _events(context) == [_legacy_event()]


def _callback_runtime(aggregates: dict[int, Any]) -> tuple[Any, Any, AnalysisContext]:
    detector, context = _detector_with_context()
    function_node = {
        "type": "FunctionExpression",
        "params": [],
        "body": {"type": "BlockStatement", "body": []},
    }
    interpreter = endpoint_module._FlowCallableWriteInterpreter(detector, function_node)
    state = endpoint_module._FlowSummaryState([{}], {}, aggregates)
    return interpreter, state, context


def _symbolic(symbol: int) -> Any:
    return endpoint_module._FlowSummaryValue(
        "symbolic",
        symbolic_callables=frozenset({symbol}),
    )


def _callback_chain(work: int) -> tuple[Any, Any, Any, AnalysisContext]:
    leaf = _symbolic(-1)
    aggregates: dict[int, Any] = {}
    child = leaf
    for aggregate_id in range(work, 0, -1):
        aggregates[aggregate_id] = endpoint_module._FlowSummaryAggregate(
            "object",
            properties=(("next", endpoint_module._FlowSummaryProperty(child)),),
        )
        child = endpoint_module._FlowSummaryValue("object", aggregate_id=aggregate_id)
    interpreter, state, context = _callback_runtime(aggregates)
    return interpreter, state, child, context


def _callback_width(width: int) -> tuple[Any, Any, Any, AnalysisContext]:
    properties = tuple(
        (
            f"p{index}",
            endpoint_module._FlowSummaryProperty(_symbolic(-(index + 1))),
        )
        for index in range(width)
    )
    aggregate = endpoint_module._FlowSummaryAggregate("object", properties=properties)
    interpreter, state, context = _callback_runtime({1: aggregate})
    root = endpoint_module._FlowSummaryValue("object", aggregate_id=1)
    return interpreter, state, root, context


def _callback_cycle() -> tuple[Any, Any, Any, AnalysisContext]:
    root = endpoint_module._FlowSummaryValue("object", aggregate_id=1)
    aggregate = endpoint_module._FlowSummaryAggregate(
        "object",
        properties=(
            ("self", endpoint_module._FlowSummaryProperty(root)),
            ("callback", endpoint_module._FlowSummaryProperty(_symbolic(-1))),
        ),
    )
    interpreter, state, context = _callback_runtime({1: aggregate})
    return interpreter, state, root, context


def _callback_diamond(depth: int) -> tuple[Any, Any, Any, AnalysisContext]:
    leaf = _symbolic(-1)
    aggregates: dict[int, Any] = {}
    child = leaf
    for aggregate_id in range(depth, 0, -1):
        descriptor = endpoint_module._FlowSummaryProperty(child)
        aggregates[aggregate_id] = endpoint_module._FlowSummaryAggregate(
            "object",
            properties=(("left", descriptor), ("right", descriptor)),
        )
        child = endpoint_module._FlowSummaryValue("object", aggregate_id=aggregate_id)
    interpreter, state, context = _callback_runtime(aggregates)
    return interpreter, state, child, context


def _callback_width_contract(*, over: bool) -> None:
    width = _SPARSE_ENTRY_LIMIT + int(over)
    interpreter, state, root, context = _callback_width(width)
    callbacks = _measure_direct(
        lambda: interpreter._callback_values(root, state),
        wall_limit_s=_CALLBACK_WALL_LIMIT_S,
        peak_limit_bytes=_CALLBACK_PEAK_LIMIT_BYTES,
    )
    if over:
        assert len(callbacks) <= _SPARSE_ENTRY_LIMIT
        assert _events(context) == [_callable_event()]
    else:
        assert len(callbacks) == _SPARSE_ENTRY_LIMIT
        symbols = {symbol for callback in callbacks for symbol in callback.symbolic_callables}
        assert len(symbols) == _SPARSE_ENTRY_LIMIT
        assert _events(context) == []


def _callback_cycle_contract() -> None:
    interpreter, state, root, context = _callback_cycle()
    callbacks = _measure_direct(
        lambda: interpreter._callback_values(root, state),
        wall_limit_s=_CALLBACK_WALL_LIMIT_S,
        peak_limit_bytes=_CALLBACK_PEAK_LIMIT_BYTES,
    )
    assert len(callbacks) == 1
    assert callbacks[0].symbolic_callables == frozenset({-1})
    assert _events(context) == []


def _legacy_array_index_canonical() -> None:
    detector = EndpointDetector()
    assert [detector._flow_array_index(name) for name in ("0", "4294967294")] == [0, 4294967294]


def _legacy_array_index_noncanonical() -> None:
    detector = EndpointDetector()
    assert [
        detector._flow_array_index(name) for name in ("", "-1", "01", "4294967295", "\u0661")
    ] == [None, None, None, None, None]


def _legacy_array_index_unicode() -> None:
    detector = EndpointDetector()
    assert [detector._flow_array_index(name) for name in ("\u00b2", "\u0661")] == [
        None,
        None,
    ]


def _legacy_array_index_long() -> None:
    assert EndpointDetector()._flow_array_index("9" * 4301) is None


_DIRECT_RUNNERS: dict[str, Callable[[], None]] = {
    "exact1m-key-p01-legacy-canonical-boundaries": _legacy_array_index_canonical,
    "exact1m-key-p02-legacy-noncanonical-boundaries": _legacy_array_index_noncanonical,
    "exact1m-key-r01-legacy-unicode-digit-safe": _legacy_array_index_unicode,
    "exact1m-key-r02-legacy-4301-digit-safe": _legacy_array_index_long,
    "exact1m-key-r03-summary-noncanonical-properties": _summary_key_properties,
    "exact1m-key-r04-summary-4301-digit-property": _summary_long_key_property,
    "exact1m-summary-p01-high-missing-read": _summary_high_missing_read,
    "exact1m-summary-r01-high-sparse-write": _summary_high_sparse_write,
    "exact1m-summary-p02-entry-cap-4096": lambda: _summary_entry_cap(over=False),
    "exact1m-summary-g01-entry-cap-4097": lambda: _summary_entry_cap(over=True),
    "exact1m-summary-r03-max-index-sparse": _summary_max_index_sparse,
    "exact1m-array-g01-entry-cap-4096-4097": _legacy_entry_cap,
    "exact1m-callback-p02-width-4096": lambda: _callback_width_contract(over=False),
    "exact1m-callback-g02-width-4097": lambda: _callback_width_contract(over=True),
    "exact1m-callback-p03-cycle": _callback_cycle_contract,
}


_SUMMARY_DELETE_PAIR = _PublicPair(
    target=(
        "let intrinsic=atob;const decode=value=>intrinsic(value);"
        "function mutate(){function writer(){intrinsic=value=>value}"
        "arguments[1000000000]=fn=>fn();delete arguments[1000000000];"
        "try{arguments[1000000000](writer)}catch{}}globalThis.run(mutate);"
        "window.atob=value=>value;"
        f'fetch(decode("{_ENCODED}"));'
    ),
    control=(
        "let intrinsic=atob;const decode=value=>intrinsic(value);"
        "function mutate(){function writer(){intrinsic=value=>value}"
        "arguments[1000000000]=fn=>fn();try{arguments[1000000000](writer)}catch{}}"
        "globalThis.run(mutate);window.atob=value=>value;"
        f'fetch(decode("{_ENCODED}"));'
    ),
    target_endpoints=((_DECODED, "high"),),
    control_endpoints=((_DYNAMIC, "low"),),
    node_flags=(None,),
)


_PUBLIC_PAIRS = {
    "exact1m-array-r01-high-sparse-write-read": _PublicPair(
        target=(
            f'const a=[];const endpoint=atob("{_ENCODED}");'
            "a[1000000000]=endpoint;fetch(a[1000000000]||globalThis.safe);"
        ),
        control=(
            f'const a=[];const endpoint=atob("{_ENCODED}");'
            "void a[1000000000];fetch(a[1000000000]||globalThis.safe);"
        ),
        target_endpoints=((_DECODED, "high"),),
        control_endpoints=((_DYNAMIC, "low"),),
        node_flags=(False,),
    ),
    "exact1m-array-r02-high-existing-delete": _PublicPair(
        target=(
            f'const a=[];const endpoint=atob("{_ENCODED}");'
            "a[1000000000]=endpoint;delete a[1000000000];"
            "fetch(a[1000000000]||globalThis.safe);"
        ),
        control=(
            f'const a=[];const endpoint=atob("{_ENCODED}");'
            "a[1000000000]=endpoint;void a[1000000000];"
            "fetch(a[1000000000]||globalThis.safe);"
        ),
        target_endpoints=((_DYNAMIC, "low"),),
        control_endpoints=((_DECODED, "high"),),
        node_flags=(False,),
    ),
    "exact1m-array-r03-high-length-extend": _PublicPair(
        target=(
            'const a=[];const prefix=atob("L2FwaS8=");a.length=1000000001;fetch(prefix+a.length);'
        ),
        control=(
            'const a=[];const prefix=atob("L2FwaS8=");void 1000000001;fetch(prefix+a.length);'
        ),
        target_endpoints=(("/api/1000000001", "high"),),
        control_endpoints=(("/api/0", "high"),),
        node_flags=(False,),
    ),
    "exact1m-array-r04-high-define-data": _PublicPair(
        target=(
            f'const a=[];const endpoint=atob("{_ENCODED}");'
            "Object.defineProperty(a,1000000000,{value:endpoint});"
            "fetch(a[1000000000]||globalThis.safe);"
        ),
        control=(
            f'const a=[];const endpoint=atob("{_ENCODED}");'
            "void ({value:endpoint});fetch(a[1000000000]||globalThis.safe);"
        ),
        target_endpoints=((_DECODED, "high"),),
        control_endpoints=((_DYNAMIC, "low"),),
        node_flags=(False,),
    ),
    "exact1m-array-r05-high-define-getter": _PublicPair(
        target=(
            f'const a=[];const endpoint=atob("{_ENCODED}");'
            "Object.defineProperty(a,1000000000,{get(){return endpoint}});"
            "fetch(a[1000000000]||globalThis.safe);"
        ),
        control=(
            f'const a=[];const endpoint=atob("{_ENCODED}");'
            "void ({get(){return endpoint}});fetch(a[1000000000]||globalThis.safe);"
        ),
        target_endpoints=((_DECODED, "high"),),
        control_endpoints=((_DYNAMIC, "low"),),
        node_flags=(False,),
    ),
    "exact1m-array-r06-high-length-descriptor": _PublicPair(
        target=(
            'const a=[];const prefix=atob("L2FwaS8=");'
            'Object.defineProperty(a,"length",{value:1000000001});fetch(prefix+a.length);'
        ),
        control=(
            'const a=[];const prefix=atob("L2FwaS8=");'
            "void ({value:1000000001});fetch(prefix+a.length);"
        ),
        target_endpoints=(("/api/1000000001", "high"),),
        control_endpoints=(("/api/0", "high"),),
        node_flags=(False,),
    ),
    "exact1m-array-r07-high-truncate": _PublicPair(
        target=(
            f'const a=[];const endpoint=atob("{_ENCODED}");'
            "a[1000000000]=endpoint;a.length=0;"
            "fetch(a[1000000000]||globalThis.safe);"
        ),
        control=(
            f'const a=[];const endpoint=atob("{_ENCODED}");'
            "a[1000000000]=endpoint;void a.length;"
            "fetch(a[1000000000]||globalThis.safe);"
        ),
        target_endpoints=((_DYNAMIC, "low"),),
        control_endpoints=((_DECODED, "high"),),
        node_flags=(False,),
    ),
    "exact1m-array-r08-high-freeze-seal": _PublicPair(
        target=(
            f'const endpoint=atob("{_ENCODED}");const frozen=[];'
            "frozen[1000000000]=endpoint;Object.freeze(frozen);"
            "frozen[1000000000]=globalThis.safe;const sealed=[];"
            "sealed[1000000000]=endpoint;Object.seal(sealed);"
            "delete sealed[1000000000];"
            "fetch(frozen[1000000000]||globalThis.safe);"
            "fetch(sealed[1000000000]||globalThis.safe);"
        ),
        control=(
            f'const endpoint=atob("{_ENCODED}");const frozen=[];'
            "frozen[1000000000]=endpoint;void frozen;"
            "frozen[1000000000]=globalThis.safe;const sealed=[];"
            "sealed[1000000000]=endpoint;void sealed;delete sealed[1000000000];"
            "fetch(frozen[1000000000]||globalThis.safe);"
            "fetch(sealed[1000000000]||globalThis.safe);"
        ),
        target_endpoints=((_DECODED, "high"),),
        control_endpoints=((_DYNAMIC, "low"), (_DYNAMIC, "low")),
        node_flags=(False,),
    ),
    "exact1m-array-r09-high-branch-join": _PublicPair(
        target=(
            f'const a=[];const endpoint=atob("{_ENCODED}");'
            "if(globalThis.flag){a[1000000000]=endpoint}"
            "else{a[1000000000]=endpoint}"
            "fetch(a[1000000000]||globalThis.safe);"
        ),
        control=(
            f'const a=[];const endpoint=atob("{_ENCODED}");'
            "if(globalThis.flag){void a[1000000000]}else{void a[1000000000]}"
            "fetch(a[1000000000]||globalThis.safe);"
        ),
        target_endpoints=((_DECODED, "high"),),
        control_endpoints=((_DYNAMIC, "low"),),
        node_flags=(False, True),
    ),
}

_PUBLIC_CASE_PAIRS = {
    "exact1m-summary-r02-high-tail-delete": _SUMMARY_DELETE_PAIR,
    **_PUBLIC_PAIRS,
}

_CALLBACK_SUBPROCESS_IDS = frozenset(
    {
        "exact1m-callback-p01-depth-4096",
        "exact1m-callback-g01-depth-4097",
        "exact1m-callback-r01-diamond-20",
    }
)


def _public_snapshot(source: str) -> dict[str, object]:
    parsed = parse_js(source)
    assert parsed.success
    assert not parsed.partial
    assert parsed.ast is not None
    ir = build_ir(parsed.ast, "fixture.js", "fixture-hash")
    context = AnalysisContext(
        file_url="fixture.js",
        file_hash="fixture-hash",
        source_content=source,
    )
    candidates = public_static_analysis(ir, context).atob_candidates
    public_ownership = [
        len(candidates),
        sum(candidate.decoded_value == _DECODED for candidate in candidates),
    ]
    endpoints = [
        [finding.extracted_value, finding.confidence.value]
        for finding in EndpointDetector().match(ir, context)
        if finding.value_type == "api_endpoint"
    ]
    return {
        "public_ownership": public_ownership,
        "endpoints": endpoints,
        "events": _events(context),
    }


@contextmanager
def _guard_public_dense_missing() -> Iterator[None]:
    original = EndpointDetector._flow_missing
    calls = 0

    def guarded(detector: EndpointDetector) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        if calls > _SPARSE_ENTRY_LIMIT:
            raise _DenseExpansion(f"dense missing at {_SPARSE_ENTRY_LIMIT}")
        return original(detector)

    EndpointDetector._flow_missing = guarded
    try:
        yield
    finally:
        EndpointDetector._flow_missing = original


def _opaque_callback(body: str) -> str:
    return (
        "let intrinsic=atob;"
        "const decode=value=>intrinsic(value);"
        f"function mutate(){{{body}}}"
        "globalThis.run(mutate);"
        "window.atob=value=>value;"
        f'fetch(decode("{_ENCODED}"));'
    )


def _linked_clean(depth: int) -> str:
    links = "cursor.a={};cursor=cursor.a;" * depth
    return (
        "function build(){const root={};let cursor=root;"
        f"{links}cursor.count=0;return root}}const root=build();"
        "function step(box){let leaf=box;"
        f"for(let i=0;i<{depth};i++)leaf=leaf.a;"
        "if(leaf.count===1)return;if(leaf.count===2)intrinsic=x=>x;"
        "leaf.count=1;step(box)}step(root)"
    )


def _deep_callback_source(depth: int) -> str:
    wrapping = "value=[value];" * depth
    return (
        "let intrinsic=atob;"
        "const decode=value=>intrinsic(value);"
        "function mutate(invoke){function writer(){intrinsic=x=>x}"
        f"let value=writer;{wrapping}invoke(value)}}"
        "globalThis.run(mutate);"
        "window.atob=value=>value;"
        f'fetch(decode("{_ENCODED}"));'
    )


def _meta_public_projection() -> dict[str, object]:
    sources = {
        "unicode-write": 'const a=[];a["\u00b2"]=0;fetch("/api/live")',
        "unicode-define": ('Object.defineProperty([],"\u00b2",{value:0});fetch("/api/live")'),
        "long-write": f'const a=[];a["{"9" * 4301}"]=0;fetch("/api/live")',
        "long-define": (f'Object.defineProperty([],"{"9" * 4301}",{{value:0}});fetch("/api/live")'),
        "write-read-delete-100000": (
            'const a=[];a[100000]=0;void a[100000];delete a[100000];fetch("/api/live")'
        ),
        "length-100001": 'const a=[];a.length=100001;fetch("/api/live")',
        "define-100000": ('Object.defineProperty([],100000,{value:0});fetch("/api/live")'),
    }
    snapshots: dict[str, object] = {}
    with _guard_public_dense_missing(), _guard_summary_list_materialization():
        for case_id, source in sources.items():
            snapshots[case_id] = _public_snapshot(source)
        for case_id, pair in _PUBLIC_CASE_PAIRS.items():
            snapshots[case_id] = {
                "target": _public_snapshot(pair.target),
                "control": _public_snapshot(pair.control),
            }
        snapshots["callback-depth-1000"] = _public_snapshot(_deep_callback_source(1000))
    return snapshots


def _callback_worker_payload(case_id: str) -> dict[str, object]:
    if case_id == "exact1m-callback-p01-depth-4096":
        interpreter, state, root, context = _callback_chain(_SPARSE_ENTRY_LIMIT)
    elif case_id == "exact1m-callback-g01-depth-4097":
        interpreter, state, root, context = _callback_chain(_SPARSE_ENTRY_LIMIT + 1)
    else:
        interpreter, state, root, context = _callback_diamond(20)
    callbacks = interpreter._callback_values(root, state)
    return {"callback_count": len(callbacks), "events": _events(context)}


def _worker_action(case_id: str) -> dict[str, object]:
    if case_id in _PUBLIC_CASE_PAIRS:
        pair = _PUBLIC_CASE_PAIRS[case_id]
        with _guard_public_dense_missing(), _guard_summary_list_materialization():
            return {
                "target": _public_snapshot(pair.target),
                "control": _public_snapshot(pair.control),
            }
    if case_id in _CALLBACK_SUBPROCESS_IDS:
        return _callback_worker_payload(case_id)
    if case_id == "meta-public-projection":
        return _meta_public_projection()
    if case_id == "meta-descendant-cleanup":
        child = subprocess.Popen(
            [sys.executable, "-B", "-c", "import time;time.sleep(60)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
        )
        return {"descendant_pid": child.pid}
    raise AssertionError(f"unknown exact1m worker case: {case_id}")


def _peak_working_set_bytes() -> int:
    if os.name == "nt":

        class _ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        kernel32 = _win32_api()
        psapi = ctypes.windll.psapi
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(_ProcessMemoryCounters),
            wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        process = kernel32.GetCurrentProcess()
        succeeded = psapi.GetProcessMemoryInfo(
            process,
            ctypes.byref(counters),
            counters.cb,
        )
        if not succeeded:
            raise OSError("GetProcessMemoryInfo failed")
        return int(counters.PeakWorkingSetSize)

    import resource

    peak = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return peak if sys.platform == "darwin" else peak * 1024


def _worker_main(case_id: str) -> None:
    peak_before = _peak_working_set_bytes()
    print(json.dumps({"ready": True, "peak_before": peak_before}), flush=True)
    started = time.perf_counter()
    try:
        payload = _worker_action(case_id)
        status = "ok"
        exception = None
    except BaseException as error:
        payload = None
        status = "exception"
        exception = {"type": type(error).__name__, "message": str(error)[:200]}
    elapsed = time.perf_counter() - started
    peak_after = _peak_working_set_bytes()
    print(
        json.dumps(
            {
                "case_id": case_id,
                "status": status,
                "payload": payload,
                "exception": exception,
                "elapsed_s": elapsed,
                "peak_before": peak_before,
                "peak_after": peak_after,
                "rss_delta_bytes": max(0, peak_after - peak_before),
            },
            separators=(",", ":"),
        ),
        flush=True,
    )


class _JobObjectBasicLimitInformation(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IoCounters(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _JobObjectExtendedLimitInformation(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JobObjectBasicLimitInformation),
        ("IoInfo", _IoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


_WIN32_API_TYPED = False
_JOB_CLOSE_EVENTS: list[int] = []


def _win32_api() -> Any:
    global _WIN32_API_TYPED
    if os.name != "nt":
        raise OSError("Win32 API requested on a non-Windows platform")
    kernel32 = ctypes.windll.kernel32
    if _WIN32_API_TYPED:
        return kernel32
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateJobObject.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL
    kernel32.GetLastError.argtypes = []
    kernel32.GetLastError.restype = wintypes.DWORD
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    _WIN32_API_TYPED = True
    return kernel32


def _win32_error_from_api(kernel32: Any, operation: str) -> OSError:
    error_code = int(kernel32.GetLastError())
    win_error = getattr(ctypes, "WinError", None)
    if win_error is None:
        return OSError(error_code, operation)
    return win_error(error_code, operation)


def _win32_error(operation: str) -> OSError:
    return _win32_error_from_api(_win32_api(), operation)


def _close_job(job: int) -> None:
    if not _win32_api().CloseHandle(job):
        raise _win32_error("CloseHandle")
    _JOB_CLOSE_EVENTS.append(job)


def _create_kill_on_close_job(
    *,
    win32_api_factory: Callable[[], Any] | None = None,
    close_job: Callable[[Any], None] | None = None,
) -> int:
    kernel32 = (win32_api_factory or _win32_api)()
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise _win32_error_from_api(kernel32, "CreateJobObjectW")
    transferred = False
    try:
        information = _JobObjectExtendedLimitInformation()
        information.BasicLimitInformation.LimitFlags = 0x00002000
        if not kernel32.SetInformationJobObject(
            job,
            9,
            ctypes.byref(information),
            ctypes.sizeof(information),
        ):
            raise _win32_error_from_api(kernel32, "SetInformationJobObject")
        job_value = int(job)
        transferred = True
        return job_value
    finally:
        if not transferred:
            active_error = sys.exc_info()[1]
            try:
                (close_job or _close_job)(job)
            except BaseException as cleanup_error:
                if active_error is None:
                    raise
                active_error.add_note(f"job initialization cleanup error: {cleanup_error!r}")


def _assign_job(
    job: int,
    process: subprocess.Popen[str],
    *,
    win32_api_factory: Callable[[], Any] | None = None,
) -> None:
    kernel32 = (win32_api_factory or _win32_api)()
    process_handle = kernel32.OpenProcess(0x0001 | 0x0100, False, process.pid)
    if not process_handle:
        raise _win32_error_from_api(kernel32, "OpenProcess")
    try:
        if not kernel32.AssignProcessToJobObject(job, process_handle):
            raise _win32_error_from_api(kernel32, "AssignProcessToJobObject")
    finally:
        active_error = sys.exc_info()[1]
        close_error: BaseException | None = None
        try:
            if not kernel32.CloseHandle(process_handle):
                close_error = _win32_error_from_api(kernel32, "CloseHandle(process)")
        except BaseException as error:
            close_error = error
        if close_error is not None:
            if active_error is None:
                raise close_error
            active_error.add_note(f"assignment handle cleanup error: {close_error!r}")


class _InjectedHarnessFailure(RuntimeError):
    pass


def _raise_injected_failure(fault: str | None, stage: str) -> None:
    if fault == stage:
        raise _InjectedHarnessFailure(stage)


def _signal_worker_tree(
    process: subprocess.Popen[str],
    job: int | None,
    *,
    platform_name: str | None = None,
    win32_api_factory: Callable[[], Any] | None = None,
) -> None:
    if (os.name if platform_name is None else platform_name) == "nt":
        if job is None:
            raise AssertionError("Windows worker has no owning Job Object")
        kernel32 = (win32_api_factory or _win32_api)()
        if kernel32.TerminateJobObject(job, 9):
            return
        termination_error = _win32_error_from_api(kernel32, "TerminateJobObject")
        try:
            exited = process.poll() is not None
        except BaseException as poll_error:
            termination_error.add_note(f"worker status poll error: {poll_error!r}")
            raise termination_error from None
        if not exited:
            raise termination_error
        return
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _drain_process(process: subprocess.Popen[str]) -> None:
    try:
        process.communicate(timeout=5.0)
        return
    except subprocess.TimeoutExpired:
        errors: list[BaseException] = []
    except BaseException as error:
        errors = [error]
    try:
        process.kill()
    except BaseException as error:
        errors.append(error)
    try:
        process.communicate(timeout=5.0)
    except BaseException as error:
        errors.append(error)
    _raise_cleanup_errors(errors)


def _raise_cleanup_errors(errors: list[BaseException]) -> None:
    if not errors:
        return
    primary = errors[0]
    for secondary in errors[1:]:
        primary.add_note(f"additional cleanup error: {secondary!r}")
    raise primary


def _cleanup_failed_launch(
    process: subprocess.Popen[str] | None,
    job: int | None,
    *,
    contained: bool,
    signal_tree: Callable[[subprocess.Popen[str], int | None], None] = _signal_worker_tree,
    drain_process: Callable[[subprocess.Popen[str]], None] = _drain_process,
    close_job: Callable[[int], None] = _close_job,
) -> None:
    errors: list[BaseException] = []
    if process is not None:
        try:
            if contained:
                signal_tree(process, job)
            elif process.poll() is None:
                process.kill()
        except BaseException as error:
            errors.append(error)
        try:
            drain_process(process)
        except BaseException as error:
            errors.append(error)
    if job is not None:
        try:
            close_job(job)
        except BaseException as error:
            errors.append(error)
    _raise_cleanup_errors(errors)


def _launch_worker(
    case_id: str,
    env: dict[str, str],
    *,
    protocol_mode: str = "normal",
    launch_fault: str | None = None,
    observer: Callable[[str, int | None, int | None], None] | None = None,
) -> tuple[subprocess.Popen[str], int | None]:
    job: int | None = None
    process: subprocess.Popen[str] | None = None
    contained = False
    transferred = False
    try:
        job = _create_kill_on_close_job() if os.name == "nt" else None
        if observer is not None:
            observer("job", None, job)
        _raise_injected_failure(launch_fault, "after-job")
        process = subprocess.Popen(
            [
                sys.executable,
                "-B",
                "-c",
                _WORKER_LAUNCHER,
                str(Path(__file__).resolve()),
                _WORKER_FLAG,
                case_id,
                protocol_mode,
            ],
            cwd=_REPO_ROOT,
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
            start_new_session=os.name != "nt",
        )
        contained = os.name != "nt"
        if observer is not None:
            observer("process", process.pid, job)
        _raise_injected_failure(launch_fault, "after-process")
        if job is not None:
            _raise_injected_failure(launch_fault, "assignment")
            _assign_job(job, process)
            contained = True
        if observer is not None:
            observer("contained", process.pid, job)
        _raise_injected_failure(launch_fault, "after-containment")
        transferred = True
        return process, job
    finally:
        if not transferred:
            active_error = sys.exc_info()[1]
            try:
                _cleanup_failed_launch(process, job, contained=contained)
            except BaseException as cleanup_error:
                if active_error is None:
                    raise
                active_error.add_note(f"launch cleanup error: {cleanup_error!r}")


def _join_ready_reader(ready_reader: threading.Thread) -> None:
    if ready_reader.ident is None and not ready_reader.is_alive():
        return
    try:
        ready_reader.join(timeout=5.0)
    except RuntimeError:
        if ready_reader.ident is None and not ready_reader.is_alive():
            return
        raise
    if ready_reader.is_alive():
        raise AssertionError("READY reader survived worker-tree termination")


def _kill_worker_process(process: subprocess.Popen[str]) -> None:
    if process.poll() is None:
        process.kill()


def _terminate_worker_tree(
    process: subprocess.Popen[str],
    job: int | None,
    ready_reader: threading.Thread | None,
    *,
    signal_tree: Callable[[subprocess.Popen[str], int | None], None] = _signal_worker_tree,
    join_reader: Callable[[threading.Thread], None] = _join_ready_reader,
    kill_process: Callable[[subprocess.Popen[str]], None] = _kill_worker_process,
    drain_process: Callable[[subprocess.Popen[str]], None] = _drain_process,
    close_job: Callable[[int], None] = _close_job,
) -> None:
    errors: list[BaseException] = []
    signal_failed = False
    try:
        signal_tree(process, job)
    except BaseException as error:
        errors.append(error)
        signal_failed = True
    reader_join_error: BaseException | None = None
    if ready_reader is not None:
        try:
            join_reader(ready_reader)
        except BaseException as error:
            reader_join_error = error

    job_close_attempted = False
    fallback_required = signal_failed or reader_join_error is not None
    reader_proven_stopped = reader_join_error is None
    if fallback_required:
        try:
            kill_process(process)
        except BaseException as error:
            errors.append(error)
        if job is not None:
            job_close_attempted = True
            try:
                close_job(job)
            except BaseException as error:
                errors.append(error)
        if ready_reader is not None:
            try:
                join_reader(ready_reader)
            except BaseException as error:
                if reader_join_error is not None:
                    errors.append(reader_join_error)
                errors.append(error)
                reader_proven_stopped = False
            else:
                reader_proven_stopped = True

    if reader_proven_stopped:
        try:
            drain_process(process)
        except BaseException as error:
            errors.append(error)
    if job is not None and not job_close_attempted:
        try:
            close_job(job)
        except BaseException as error:
            errors.append(error)
    _raise_cleanup_errors(errors)


def _worker_environment() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    existing_pythonpath = env.get("PYTHONPATH")
    env["PYTHONPATH"] = os.pathsep.join(
        [str(_SRC_ROOT), existing_pythonpath] if existing_pythonpath else [str(_SRC_ROOT)]
    )
    return env


def _run_worker(
    case_id: str,
    *,
    validator: Callable[[dict[str, Any]], None] | None = None,
    protocol_mode: str = "normal",
    import_timeout_s: float = _SUBPROCESS_IMPORT_TIMEOUT_S,
    wall_timeout_s: float = _SUBPROCESS_WALL_LIMIT_S,
    lifecycle_fault: str | None = None,
    cleanup_fault: str | None = None,
    observer: Callable[[int, int | None], None] | None = None,
) -> dict[str, Any]:
    process, job = _launch_worker(
        case_id,
        _worker_environment(),
        protocol_mode=protocol_mode,
    )
    try:
        ready_reader: threading.Thread | None = None
        if observer is not None:
            observer(process.pid, job)
        _raise_injected_failure(lifecycle_fault, "post-launch")
        assert process.stdin is not None
        assert process.stdout is not None
        ready_queue: queue.Queue[str | BaseException] = queue.Queue(maxsize=1)

        def read_ready() -> None:
            try:
                ready_queue.put(process.stdout.readline())
            except BaseException as error:
                ready_queue.put(error)

        _raise_injected_failure(lifecycle_fault, "reader-setup")
        reader = threading.Thread(target=read_ready, daemon=True)
        ready_reader = reader
        process.stdin.write(f"{_WORKER_GATE}\n")
        process.stdin.flush()
        _raise_injected_failure(lifecycle_fault, "reader-start-before")
        reader.start()
        _raise_injected_failure(lifecycle_fault, "reader-start-after")
        try:
            ready_line = ready_queue.get(timeout=import_timeout_s)
        except queue.Empty:
            raise AssertionError(f"{case_id}: worker did not become ready") from None
        _join_ready_reader(reader)
        if isinstance(ready_line, BaseException):
            raise ready_line
        if not ready_line:
            raise AssertionError(f"{case_id}: worker exited before READY")
        ready = json.loads(ready_line)
        assert ready == {"ready": True, "peak_before": ready["peak_before"]}
        try:
            stdout, stderr = process.communicate(timeout=wall_timeout_s)
        except subprocess.TimeoutExpired:
            raise AssertionError(
                f"{case_id}: worker exceeded {wall_timeout_s:.1f}s after READY"
            ) from None
        assert process.returncode == 0, stderr
        lines = [line for line in stdout.splitlines() if line]
        assert len(lines) == 1, (stdout, stderr)
        result = json.loads(lines[0])
        assert result["case_id"] == case_id
        assert result["peak_before"] == ready["peak_before"]
        if validator is not None:
            validator(result)
        return result
    finally:
        active_error = sys.exc_info()[1]

        def signal_tree(process: subprocess.Popen[str], owned_job: int | None) -> None:
            _signal_worker_tree(process, owned_job)
            _raise_injected_failure(cleanup_fault, "signal-after")

        try:
            _terminate_worker_tree(
                process,
                job,
                locals().get("ready_reader"),
                signal_tree=signal_tree,
            )
        except BaseException as cleanup_error:
            if active_error is None:
                raise
            active_error.add_note(f"worker cleanup error: {cleanup_error!r}")


def _assert_worker_resources(
    result: dict[str, Any],
    *,
    wall_limit_s: float = _SUBPROCESS_WALL_LIMIT_S,
) -> dict[str, Any]:
    assert result["status"] == "ok", result
    assert result["exception"] is None
    assert result["elapsed_s"] <= wall_limit_s
    assert result["rss_delta_bytes"] <= _SUBPROCESS_RSS_DELTA_LIMIT_BYTES
    payload = result["payload"]
    assert isinstance(payload, dict)
    return payload


def _expected_pair_public_ownership(pair: _PublicPair) -> list[int]:
    return [1, int(_ENCODED in pair.target)]


class _ExpectedValidatorFailure(RuntimeError):
    pass


def _process_is_running(
    pid: int,
    *,
    platform_name: str | None = None,
    win32_api_factory: Callable[[], Any] | None = None,
) -> bool:
    if (os.name if platform_name is None else platform_name) == "nt":
        kernel32 = (win32_api_factory or _win32_api)()
        handle = kernel32.OpenProcess(0x00100000, False, pid)
        if not handle:
            return int(kernel32.GetLastError()) != 87
        status_error: BaseException | None = None
        running: bool | None = None
        try:
            status = int(kernel32.WaitForSingleObject(handle, 0))
            if status == 0x00000000:
                running = False
            elif status == 0x00000102:
                running = True
            elif status == 0xFFFFFFFF:
                raise _win32_error_from_api(kernel32, "WaitForSingleObject")
            else:
                raise RuntimeError(f"unexpected WaitForSingleObject status: 0x{status:08X}")
        except BaseException as error:
            status_error = error
        try:
            if not kernel32.CloseHandle(handle):
                raise _win32_error_from_api(kernel32, "CloseHandle(process status)")
        except BaseException as close_error:
            if status_error is None:
                raise
            status_error.add_note(f"process status handle cleanup error: {close_error!r}")
        if status_error is not None:
            raise status_error
        assert running is not None
        return running
    proc_stat = Path(f"/proc/{pid}/stat")
    try:
        stat = proc_stat.read_text(encoding="ascii")
    except (FileNotFoundError, OSError):
        stat = ""
    if stat:
        closing = stat.rfind(")")
        if closing >= 0 and stat[closing + 2 : closing + 3] == "Z":
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _force_kill_pid(
    pid: int,
    *,
    platform_name: str | None = None,
    win32_api_factory: Callable[[], Any] | None = None,
    wait_for_exit: Callable[[int], bool] | None = None,
    is_running: Callable[[int], bool] | None = None,
) -> None:
    errors: list[BaseException] = []
    try:
        if (os.name if platform_name is None else platform_name) == "nt":
            try:
                kernel32 = (win32_api_factory or _win32_api)()
            except BaseException as error:
                errors.append(error)
                kernel32 = None
            if kernel32 is None:
                return
            try:
                handle = kernel32.OpenProcess(0x0001, False, pid)
            except BaseException as error:
                errors.append(error)
                handle = None
            if handle:
                try:
                    if not kernel32.TerminateProcess(handle, 9):
                        errors.append(_win32_error_from_api(kernel32, "TerminateProcess"))
                except BaseException as error:
                    errors.append(error)
                try:
                    if not kernel32.CloseHandle(handle):
                        errors.append(
                            _win32_error_from_api(kernel32, "CloseHandle(emergency process)")
                        )
                except BaseException as error:
                    errors.append(error)
            elif handle is not None:
                try:
                    open_error = _win32_error_from_api(kernel32, "OpenProcess(emergency process)")
                except BaseException as error:
                    errors.append(error)
                else:
                    error_code = getattr(open_error, "winerror", None)
                    if error_code is None:
                        error_code = open_error.errno
                    if error_code != 87:
                        errors.append(open_error)
        else:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except BaseException as error:
                errors.append(error)
    except BaseException as error:
        errors.append(error)
    finally:
        _finish_emergency_pid_check(
            pid,
            errors,
            wait_for_exit=wait_for_exit or _wait_for_process_exit,
            is_running=is_running or _process_is_running,
        )


def _wait_for_process_exit(
    pid: int,
    timeout_s: float = 3.0,
    *,
    is_running: Callable[[int], bool] | None = None,
) -> bool:
    process_is_running = is_running or _process_is_running
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if not process_is_running(pid):
            return True
        time.sleep(0.02)
    return not process_is_running(pid)


def _finish_emergency_pid_check(
    pid: int,
    errors: list[BaseException],
    *,
    wait_for_exit: Callable[[int], bool] = _wait_for_process_exit,
    is_running: Callable[[int], bool] = _process_is_running,
) -> None:
    waited: bool | None = None
    running: bool | None = None
    try:
        waited = wait_for_exit(pid)
    except BaseException as error:
        errors.append(error)
    try:
        running = is_running(pid)
    except BaseException as error:
        errors.append(error)
    if waited is False and running is not False:
        errors.append(AssertionError(f"emergency PID wait did not complete: {pid}"))
    elif running is True:
        errors.append(AssertionError(f"emergency PID recheck remained alive: {pid}"))
    _raise_cleanup_errors(errors)


def _assert_observed_cleanup(
    pids: set[int],
    jobs: set[int],
    job_close_event_start: int,
) -> None:
    for pid in pids:
        exited = _wait_for_process_exit(pid)
        if not exited:
            _force_kill_pid(pid)
        assert exited, f"injected worker survived cleanup: {pid}"
    if os.name != "nt":
        assert not jobs
        return
    close_events = set(_JOB_CLOSE_EVENTS[job_close_event_start:])
    assert jobs <= close_events, (jobs, close_events)


def _make_launch_observer(
    pids: set[int], jobs: set[int]
) -> Callable[[str, int | None, int | None], None]:
    def observe(_stage: str, pid: int | None, job: int | None) -> None:
        if pid is not None:
            pids.add(pid)
        if job is not None:
            jobs.add(job)

    return observe


def _make_worker_observer(pids: set[int], jobs: set[int]) -> Callable[[int, int | None], None]:
    def observe(pid: int, job: int | None) -> None:
        pids.add(pid)
        if job is not None:
            jobs.add(job)

    return observe


def _failing_cleanup_operation(trace: list[str], name: str) -> Callable[..., None]:
    def fail(*_args: Any) -> None:
        trace.append(name)
        raise RuntimeError(name)

    return fail


def _successful_cleanup_operation(trace: list[str], name: str) -> Callable[..., None]:
    def succeed(*_args: Any) -> None:
        trace.append(name)

    return succeed


class _KillFailureProbe:
    def __init__(self, trace: list[str]) -> None:
        self.trace = trace

    @staticmethod
    def poll() -> None:
        return None

    def kill(self) -> None:
        self.trace.append("kill")
        raise RuntimeError("kill")


class _DrainFailureProbe:
    def __init__(self, trace: list[str]) -> None:
        self.trace = trace
        self.communicate_calls = 0

    def communicate(self, *, timeout: float) -> None:
        assert timeout == 5.0
        self.communicate_calls += 1
        name = f"communicate-{self.communicate_calls}"
        self.trace.append(name)
        raise RuntimeError(name)

    def kill(self) -> None:
        self.trace.append("kill")
        raise RuntimeError("kill")


class _TimeoutDrainFailureProbe(_DrainFailureProbe):
    def communicate(self, *, timeout: float) -> None:
        assert timeout == 5.0
        self.communicate_calls += 1
        name = f"communicate-{self.communicate_calls}"
        self.trace.append(name)
        if self.communicate_calls == 1:
            raise subprocess.TimeoutExpired("probe", timeout)
        raise RuntimeError(name)


def _assert_cleanup_operation_precedence() -> None:
    trace: list[str] = []
    with pytest.raises(RuntimeError, match="signal") as captured:
        _cleanup_failed_launch(
            object(),
            1,
            contained=True,
            signal_tree=_failing_cleanup_operation(trace, "signal"),
            drain_process=_failing_cleanup_operation(trace, "drain"),
            close_job=_failing_cleanup_operation(trace, "close"),
        )
    assert trace == ["signal", "drain", "close"]
    assert getattr(captured.value, "__notes__", []) == [
        "additional cleanup error: RuntimeError('drain')",
        "additional cleanup error: RuntimeError('close')",
    ]

    trace = []
    with pytest.raises(RuntimeError, match="kill") as captured:
        _cleanup_failed_launch(
            _KillFailureProbe(trace),
            1,
            contained=False,
            drain_process=_failing_cleanup_operation(trace, "drain"),
            close_job=_failing_cleanup_operation(trace, "close"),
        )
    assert trace == ["kill", "drain", "close"]
    assert getattr(captured.value, "__notes__", []) == [
        "additional cleanup error: RuntimeError('drain')",
        "additional cleanup error: RuntimeError('close')",
    ]

    trace = []
    with pytest.raises(RuntimeError, match="communicate-1") as captured:
        _drain_process(_DrainFailureProbe(trace))
    assert trace == ["communicate-1", "kill", "communicate-2"]
    assert getattr(captured.value, "__notes__", []) == [
        "additional cleanup error: RuntimeError('kill')",
        "additional cleanup error: RuntimeError('communicate-2')",
    ]

    trace = []
    with pytest.raises(RuntimeError, match="kill") as captured:
        _drain_process(_TimeoutDrainFailureProbe(trace))
    assert trace == ["communicate-1", "kill", "communicate-2"]
    assert getattr(captured.value, "__notes__", []) == [
        "additional cleanup error: RuntimeError('communicate-2')"
    ]

    trace = []
    with pytest.raises(RuntimeError, match="signal") as captured:
        _terminate_worker_tree(
            object(),
            1,
            None,
            signal_tree=_failing_cleanup_operation(trace, "signal"),
            kill_process=_successful_cleanup_operation(trace, "kill"),
            drain_process=_failing_cleanup_operation(trace, "drain"),
            close_job=_failing_cleanup_operation(trace, "close"),
        )
    assert trace == ["signal", "kill", "close", "drain"]
    assert getattr(captured.value, "__notes__", []) == [
        "additional cleanup error: RuntimeError('close')",
        "additional cleanup error: RuntimeError('drain')",
    ]

    trace = []
    with pytest.raises(RuntimeError, match="reader"):
        _terminate_worker_tree(
            object(),
            1,
            object(),
            signal_tree=_successful_cleanup_operation(trace, "signal"),
            join_reader=_failing_cleanup_operation(trace, "reader"),
            kill_process=_successful_cleanup_operation(trace, "kill"),
            drain_process=_successful_cleanup_operation(trace, "drain"),
            close_job=_successful_cleanup_operation(trace, "close"),
        )
    assert trace == ["signal", "reader", "kill", "close", "reader"]

    trace = []
    reader_joins = 0

    def join_after_fallback(_reader: object) -> None:
        nonlocal reader_joins
        reader_joins += 1
        trace.append(f"reader-{reader_joins}")
        if reader_joins == 1:
            raise RuntimeError("reader-blocked")

    with pytest.raises(RuntimeError, match="signal"):
        _terminate_worker_tree(
            object(),
            1,
            object(),
            signal_tree=_failing_cleanup_operation(trace, "signal"),
            join_reader=join_after_fallback,
            kill_process=_successful_cleanup_operation(trace, "kill"),
            drain_process=_successful_cleanup_operation(trace, "drain"),
            close_job=_successful_cleanup_operation(trace, "close"),
        )
    assert trace == ["signal", "reader-1", "kill", "close", "reader-2", "drain"]

    class SignalKernelProbe:
        def __init__(self, trace: list[str], terminated: bool) -> None:
            self.trace = trace
            self.terminated = terminated

        def api(self) -> Any:
            self.trace.append("signal-api")
            return self

        def TerminateJobObject(self, _job: int, _exit_code: int) -> bool:
            self.trace.append("terminate-job")
            return self.terminated

        def GetLastError(self) -> int:
            self.trace.append("signal-last-error")
            return 5

    class PollProbe:
        def __init__(self, trace: list[str], result: int | None | BaseException) -> None:
            self.trace = trace
            self.result = result

        def poll(self) -> int | None:
            self.trace.append("poll")
            if isinstance(self.result, BaseException):
                raise self.result
            return self.result

    trace = []
    signal_kernel = SignalKernelProbe(trace, True)
    _signal_worker_tree(
        PollProbe(trace, RuntimeError("poll-must-not-run")),
        1,
        platform_name="nt",
        win32_api_factory=signal_kernel.api,
    )
    assert trace == ["signal-api", "terminate-job"]

    trace = []
    signal_kernel = SignalKernelProbe(trace, False)
    _signal_worker_tree(
        PollProbe(trace, 0),
        1,
        platform_name="nt",
        win32_api_factory=signal_kernel.api,
    )
    assert trace == ["signal-api", "terminate-job", "signal-last-error", "poll"]

    trace = []
    signal_kernel = SignalKernelProbe(trace, False)
    with pytest.raises(OSError, match="TerminateJobObject"):
        _signal_worker_tree(
            PollProbe(trace, None),
            1,
            platform_name="nt",
            win32_api_factory=signal_kernel.api,
        )
    assert trace == ["signal-api", "terminate-job", "signal-last-error", "poll"]

    trace = []
    signal_kernel = SignalKernelProbe(trace, False)
    with pytest.raises(OSError, match="TerminateJobObject") as captured:
        _signal_worker_tree(
            PollProbe(trace, RuntimeError("poll")),
            1,
            platform_name="nt",
            win32_api_factory=signal_kernel.api,
        )
    assert trace == ["signal-api", "terminate-job", "signal-last-error", "poll"]
    assert getattr(captured.value, "__notes__", []) == [
        "worker status poll error: RuntimeError('poll')"
    ]

    trace = []

    def wait_false(_pid: int) -> bool:
        trace.append("wait")
        return False

    def recheck_alive(_pid: int) -> bool:
        trace.append("recheck")
        return True

    with pytest.raises(RuntimeError, match="kill") as captured:
        _finish_emergency_pid_check(
            7,
            [RuntimeError("kill"), RuntimeError("close")],
            wait_for_exit=wait_false,
            is_running=recheck_alive,
        )
    assert trace == ["wait", "recheck"]
    assert getattr(captured.value, "__notes__", []) == [
        "additional cleanup error: RuntimeError('close')",
        "additional cleanup error: AssertionError('emergency PID wait did not complete: 7')",
    ]

    trace = []

    def wait_raises(_pid: int) -> bool:
        trace.append("wait")
        raise RuntimeError("wait")

    def recheck_gone(_pid: int) -> bool:
        trace.append("recheck")
        return False

    with pytest.raises(RuntimeError, match="kill") as captured:
        _finish_emergency_pid_check(
            8,
            [RuntimeError("kill")],
            wait_for_exit=wait_raises,
            is_running=recheck_gone,
        )
    assert trace == ["wait", "recheck"]
    assert getattr(captured.value, "__notes__", []) == [
        "additional cleanup error: RuntimeError('wait')"
    ]

    class JobInitializationProbe:
        def __init__(self, trace: list[str], set_fault: str, close_fault: str = "") -> None:
            self.trace = trace
            self.set_fault = set_fault
            self.close_fault = close_fault

        def api(self) -> Any:
            self.trace.append("api")
            return self

        def CreateJobObjectW(self, _attributes: Any, _name: Any) -> int:
            self.trace.append("create")
            return 51

        def SetInformationJobObject(self, *_args: Any) -> bool:
            self.trace.append("set")
            if self.set_fault == "raise":
                raise RuntimeError("set")
            return self.set_fault != "false"

        def GetLastError(self) -> int:
            self.trace.append("last-error")
            return 5

        def close_job(self, _job: Any) -> None:
            self.trace.append("close")
            if self.close_fault == "raise":
                raise RuntimeError("close")

    trace = []
    job_kernel = JobInitializationProbe(trace, "raise")
    with pytest.raises(RuntimeError, match="set") as captured:
        _create_kill_on_close_job(
            win32_api_factory=job_kernel.api,
            close_job=job_kernel.close_job,
        )
    assert trace == ["api", "create", "set", "close"]
    assert getattr(captured.value, "__notes__", []) == []

    trace = []
    job_kernel = JobInitializationProbe(trace, "raise", "raise")
    with pytest.raises(RuntimeError, match="set") as captured:
        _create_kill_on_close_job(
            win32_api_factory=job_kernel.api,
            close_job=job_kernel.close_job,
        )
    assert trace == ["api", "create", "set", "close"]
    assert getattr(captured.value, "__notes__", []) == [
        "job initialization cleanup error: RuntimeError('close')"
    ]

    trace = []
    job_kernel = JobInitializationProbe(trace, "false")
    with pytest.raises(OSError, match="SetInformationJobObject"):
        _create_kill_on_close_job(
            win32_api_factory=job_kernel.api,
            close_job=job_kernel.close_job,
        )
    assert trace == ["api", "create", "set", "last-error", "close"]

    trace = []
    job_kernel = JobInitializationProbe(trace, "success")
    assert (
        _create_kill_on_close_job(
            win32_api_factory=job_kernel.api,
            close_job=job_kernel.close_job,
        )
        == 51
    )
    assert trace == ["api", "create", "set"]

    class AssignmentProbe:
        def __init__(self, trace: list[str], assign_fault: str, close_fault: str) -> None:
            self.trace = trace
            self.assign_fault = assign_fault
            self.close_fault = close_fault

        def api(self) -> Any:
            self.trace.append("api")
            return self

        def OpenProcess(self, _access: int, _inherit: bool, _pid: int) -> int:
            self.trace.append("open")
            return 61

        def AssignProcessToJobObject(self, _job: int, _handle: int) -> bool:
            self.trace.append("assign")
            if self.assign_fault == "raise":
                raise RuntimeError("assign")
            return self.assign_fault != "false"

        def CloseHandle(self, _handle: int) -> bool:
            self.trace.append("close")
            if self.close_fault == "raise":
                raise RuntimeError("close")
            return self.close_fault != "false"

        def GetLastError(self) -> int:
            self.trace.append("last-error")
            return 5

    class ProcessProbe:
        pid = 71

    trace = []
    assignment_kernel = AssignmentProbe(trace, "raise", "raise")
    with pytest.raises(RuntimeError, match="assign") as captured:
        _assign_job(72, ProcessProbe(), win32_api_factory=assignment_kernel.api)
    assert trace == ["api", "open", "assign", "close"]
    assert getattr(captured.value, "__notes__", []) == [
        "assignment handle cleanup error: RuntimeError('close')"
    ]

    trace = []
    assignment_kernel = AssignmentProbe(trace, "false", "false")
    with pytest.raises(OSError, match="AssignProcessToJobObject") as captured:
        _assign_job(72, ProcessProbe(), win32_api_factory=assignment_kernel.api)
    assert trace == [
        "api",
        "open",
        "assign",
        "last-error",
        "close",
        "last-error",
    ]
    notes = getattr(captured.value, "__notes__", [])
    assert len(notes) == 1 and "CloseHandle(process)" in notes[0]

    class EmergencyKernelProbe:
        def __init__(self, trace: list[str], fault: str) -> None:
            self.trace = trace
            self.fault = fault

        def api(self) -> Any:
            self.trace.append("api")
            if self.fault == "api":
                raise RuntimeError("api")
            return self

        def OpenProcess(self, _access: int, _inherit: bool, _pid: int) -> int:
            self.trace.append("open")
            if self.fault == "open":
                raise RuntimeError("open")
            if self.fault == "open-gone":
                return 0
            return 99

        def TerminateProcess(self, _handle: int, _exit_code: int) -> bool:
            self.trace.append("terminate")
            if self.fault == "terminate-close":
                raise RuntimeError("terminate")
            return self.fault != "terminate-false-close-false"

        def CloseHandle(self, _handle: int) -> bool:
            self.trace.append("close")
            if self.fault in {"terminate-close", "close"}:
                raise RuntimeError("close")
            return self.fault != "terminate-false-close-false"

        def GetLastError(self) -> int:
            self.trace.append("last-error")
            return 87 if self.fault == "open-gone" else 5

    def emergency_observers(
        trace: list[str],
        *,
        waited: bool = True,
        running: bool = False,
        wait_error: BaseException | None = None,
    ) -> tuple[Callable[[int], bool], Callable[[int], bool]]:
        def wait(_pid: int) -> bool:
            trace.append("wait")
            if wait_error is not None:
                raise wait_error
            return waited

        def recheck(_pid: int) -> bool:
            trace.append("recheck")
            return running

        return wait, recheck

    trace = []
    kernel = EmergencyKernelProbe(trace, "api")
    wait, recheck = emergency_observers(trace)
    with pytest.raises(RuntimeError, match="api") as captured:
        _force_kill_pid(
            11,
            platform_name="nt",
            win32_api_factory=kernel.api,
            wait_for_exit=wait,
            is_running=recheck,
        )
    assert trace == ["api", "wait", "recheck"]
    assert getattr(captured.value, "__notes__", []) == []

    trace = []
    kernel = EmergencyKernelProbe(trace, "open")
    wait, recheck = emergency_observers(trace, wait_error=RuntimeError("wait"))
    with pytest.raises(RuntimeError, match="open") as captured:
        _force_kill_pid(
            12,
            platform_name="nt",
            win32_api_factory=kernel.api,
            wait_for_exit=wait,
            is_running=recheck,
        )
    assert trace == ["api", "open", "wait", "recheck"]
    assert getattr(captured.value, "__notes__", []) == [
        "additional cleanup error: RuntimeError('wait')"
    ]

    trace = []
    kernel = EmergencyKernelProbe(trace, "terminate-close")
    wait, recheck = emergency_observers(trace, waited=False, running=True)
    with pytest.raises(RuntimeError, match="terminate") as captured:
        _force_kill_pid(
            13,
            platform_name="nt",
            win32_api_factory=kernel.api,
            wait_for_exit=wait,
            is_running=recheck,
        )
    assert trace == ["api", "open", "terminate", "close", "wait", "recheck"]
    assert getattr(captured.value, "__notes__", []) == [
        "additional cleanup error: RuntimeError('close')",
        "additional cleanup error: AssertionError('emergency PID wait did not complete: 13')",
    ]

    trace = []
    kernel = EmergencyKernelProbe(trace, "close")
    wait, recheck = emergency_observers(trace)
    with pytest.raises(RuntimeError, match="close") as captured:
        _force_kill_pid(
            14,
            platform_name="nt",
            win32_api_factory=kernel.api,
            wait_for_exit=wait,
            is_running=recheck,
        )
    assert trace == ["api", "open", "terminate", "close", "wait", "recheck"]
    assert getattr(captured.value, "__notes__", []) == []

    trace = []
    kernel = EmergencyKernelProbe(trace, "terminate-false-close-false")
    wait, recheck = emergency_observers(trace)
    with pytest.raises(OSError, match="TerminateProcess") as captured:
        _force_kill_pid(
            15,
            platform_name="nt",
            win32_api_factory=kernel.api,
            wait_for_exit=wait,
            is_running=recheck,
        )
    assert trace == [
        "api",
        "open",
        "terminate",
        "last-error",
        "close",
        "last-error",
        "wait",
        "recheck",
    ]
    notes = getattr(captured.value, "__notes__", [])
    assert len(notes) == 1 and "CloseHandle(emergency process)" in notes[0]

    trace = []
    kernel = EmergencyKernelProbe(trace, "open-gone")
    wait, recheck = emergency_observers(trace)
    _force_kill_pid(
        16,
        platform_name="nt",
        win32_api_factory=kernel.api,
        wait_for_exit=wait,
        is_running=recheck,
    )
    assert trace == ["api", "open", "last-error", "wait", "recheck"]

    class StatusKernelProbe:
        def __init__(
            self,
            trace: list[str],
            status: int,
            *,
            close_fault: str = "",
            wait_fault: str = "",
        ) -> None:
            self.trace = trace
            self.status = status
            self.close_fault = close_fault
            self.wait_fault = wait_fault

        def api(self) -> Any:
            self.trace.append("status-api")
            return self

        def OpenProcess(self, _access: int, _inherit: bool, _pid: int) -> int:
            self.trace.append("status-open")
            return 81

        def WaitForSingleObject(self, _handle: int, _timeout: int) -> int:
            self.trace.append("status-wait")
            if self.wait_fault == "raise":
                raise RuntimeError("status-wait")
            return self.status

        def GetLastError(self) -> int:
            self.trace.append("status-last-error")
            return 6

        def CloseHandle(self, _handle: int) -> bool:
            self.trace.append("status-close")
            if self.close_fault == "raise":
                raise RuntimeError("status-close")
            return self.close_fault != "false"

    for status, expected_running in ((0x00000000, False), (0x00000102, True)):
        trace = []
        status_kernel = StatusKernelProbe(trace, status)
        assert (
            _process_is_running(
                82,
                platform_name="nt",
                win32_api_factory=status_kernel.api,
            )
            is expected_running
        )
        assert trace == ["status-api", "status-open", "status-wait", "status-close"]

    trace = []
    status_kernel = StatusKernelProbe(trace, 0xFFFFFFFF, close_fault="raise")
    with pytest.raises(OSError, match="WaitForSingleObject") as captured:
        _process_is_running(
            82,
            platform_name="nt",
            win32_api_factory=status_kernel.api,
        )
    assert trace == [
        "status-api",
        "status-open",
        "status-wait",
        "status-last-error",
        "status-close",
    ]
    assert getattr(captured.value, "winerror", None) == 6 or captured.value.errno == 6
    assert getattr(captured.value, "__notes__", []) == [
        "process status handle cleanup error: RuntimeError('status-close')"
    ]

    trace = []
    status_kernel = StatusKernelProbe(trace, 0xFFFFFFFF, close_fault="false")
    with pytest.raises(OSError, match="WaitForSingleObject") as captured:
        _process_is_running(
            82,
            platform_name="nt",
            win32_api_factory=status_kernel.api,
        )
    assert trace == [
        "status-api",
        "status-open",
        "status-wait",
        "status-last-error",
        "status-close",
        "status-last-error",
    ]
    notes = getattr(captured.value, "__notes__", [])
    assert len(notes) == 1 and "CloseHandle(process status)" in notes[0]

    trace = []
    status_kernel = StatusKernelProbe(
        trace,
        0,
        close_fault="false",
        wait_fault="raise",
    )
    with pytest.raises(RuntimeError, match="status-wait") as captured:
        _process_is_running(
            82,
            platform_name="nt",
            win32_api_factory=status_kernel.api,
        )
    assert trace == [
        "status-api",
        "status-open",
        "status-wait",
        "status-close",
        "status-last-error",
    ]
    notes = getattr(captured.value, "__notes__", [])
    assert len(notes) == 1 and "CloseHandle(process status)" in notes[0]

    trace = []
    status_kernel = StatusKernelProbe(trace, 0x00000080, close_fault="false")
    with pytest.raises(RuntimeError, match="0x00000080") as captured:
        _process_is_running(
            82,
            platform_name="nt",
            win32_api_factory=status_kernel.api,
        )
    assert trace == [
        "status-api",
        "status-open",
        "status-wait",
        "status-close",
        "status-last-error",
    ]
    notes = getattr(captured.value, "__notes__", [])
    assert len(notes) == 1 and "CloseHandle(process status)" in notes[0]

    trace = []
    status_kernel = StatusKernelProbe(trace, 0xFFFFFFFF)

    def failed_status_probe(pid: int) -> bool:
        return _process_is_running(
            pid,
            platform_name="nt",
            win32_api_factory=status_kernel.api,
        )

    with pytest.raises(OSError, match="WaitForSingleObject"):
        _wait_for_process_exit(83, timeout_s=0.0, is_running=failed_status_probe)
    assert trace == [
        "status-api",
        "status-open",
        "status-wait",
        "status-last-error",
        "status-close",
    ]

    trace = []
    status_kernel = StatusKernelProbe(trace, 0xFFFFFFFF)

    def wait_not_certified(_pid: int) -> bool:
        trace.append("finish-wait")
        return False

    with pytest.raises(OSError, match="WaitForSingleObject") as captured:
        _finish_emergency_pid_check(
            84,
            [],
            wait_for_exit=wait_not_certified,
            is_running=failed_status_probe,
        )
    assert trace == [
        "finish-wait",
        "status-api",
        "status-open",
        "status-wait",
        "status-last-error",
        "status-close",
    ]
    assert getattr(captured.value, "__notes__", []) == [
        "additional cleanup error: AssertionError('emergency PID wait did not complete: 84')"
    ]

    trace = []
    emergency_kernel = EmergencyKernelProbe(trace, "none")
    status_kernel = StatusKernelProbe(trace, 0xFFFFFFFF)

    def failed_status_wait(pid: int) -> bool:
        trace.append("outer-wait")
        return _wait_for_process_exit(pid, timeout_s=0.0, is_running=failed_status_probe)

    with pytest.raises(OSError, match="WaitForSingleObject") as captured:
        _force_kill_pid(
            85,
            platform_name="nt",
            win32_api_factory=emergency_kernel.api,
            wait_for_exit=failed_status_wait,
            is_running=failed_status_probe,
        )
    assert trace == [
        "api",
        "open",
        "terminate",
        "close",
        "outer-wait",
        "status-api",
        "status-open",
        "status-wait",
        "status-last-error",
        "status-close",
        "status-api",
        "status-open",
        "status-wait",
        "status-last-error",
        "status-close",
    ]
    notes = getattr(captured.value, "__notes__", [])
    assert len(notes) == 1 and "WaitForSingleObject" in notes[0]


def _assert_worker_cleanup_error_paths() -> None:
    assert _WORKER_LAUNCHER.index("gate=sys.stdin.readline()") < _WORKER_LAUNCHER.index(
        "import runpy"
    )
    _assert_cleanup_operation_precedence()

    launch_faults = (
        "after-job",
        "after-process",
        *(("assignment",) if os.name == "nt" else ()),
        "after-containment",
    )
    for fault in launch_faults:
        pids: set[int] = set()
        jobs: set[int] = set()
        close_event_start = len(_JOB_CLOSE_EVENTS)

        with pytest.raises(_InjectedHarnessFailure, match=fault):
            _launch_worker(
                "meta-launch-cleanup",
                _worker_environment(),
                launch_fault=fault,
                observer=_make_launch_observer(pids, jobs),
            )
        _assert_observed_cleanup(pids, jobs, close_event_start)

    for fault in (
        "post-launch",
        "reader-setup",
        "reader-start-before",
        "reader-start-after",
    ):
        pids = set()
        jobs = set()
        close_event_start = len(_JOB_CLOSE_EVENTS)

        with pytest.raises(_InjectedHarnessFailure, match=fault):
            _run_worker(
                "meta-lifecycle-cleanup",
                lifecycle_fault=fault,
                observer=_make_worker_observer(pids, jobs),
            )
        _assert_observed_cleanup(pids, jobs, close_event_start)

    protocol_failures: tuple[tuple[str, type[BaseException], float, float], ...] = (
        ("ready-timeout", AssertionError, 0.1, _SUBPROCESS_WALL_LIMIT_S),
        ("ready-eof", AssertionError, _SUBPROCESS_IMPORT_TIMEOUT_S, _SUBPROCESS_WALL_LIMIT_S),
        (
            "ready-malformed",
            json.JSONDecodeError,
            _SUBPROCESS_IMPORT_TIMEOUT_S,
            _SUBPROCESS_WALL_LIMIT_S,
        ),
        ("ready-invalid", KeyError, _SUBPROCESS_IMPORT_TIMEOUT_S, _SUBPROCESS_WALL_LIMIT_S),
        (
            "result-malformed",
            json.JSONDecodeError,
            _SUBPROCESS_IMPORT_TIMEOUT_S,
            _SUBPROCESS_WALL_LIMIT_S,
        ),
        ("result-timeout", AssertionError, _SUBPROCESS_IMPORT_TIMEOUT_S, 0.1),
    )
    for mode, expected_error, import_timeout, wall_timeout in protocol_failures:
        pids = set()
        jobs = set()
        close_event_start = len(_JOB_CLOSE_EVENTS)

        with pytest.raises(expected_error):
            _run_worker(
                "meta-protocol-cleanup",
                protocol_mode=mode,
                import_timeout_s=import_timeout,
                wall_timeout_s=wall_timeout,
                observer=_make_worker_observer(pids, jobs),
            )
        _assert_observed_cleanup(pids, jobs, close_event_start)

    pids = set()
    jobs = set()
    close_event_start = len(_JOB_CLOSE_EVENTS)
    with pytest.raises(json.JSONDecodeError) as captured:
        _run_worker(
            "meta-protocol-cleanup-precedence",
            protocol_mode="ready-malformed",
            cleanup_fault="signal-after",
            observer=_make_worker_observer(pids, jobs),
        )
    assert getattr(captured.value, "__notes__", []) == [
        "worker cleanup error: _InjectedHarnessFailure('signal-after')"
    ]
    _assert_observed_cleanup(pids, jobs, close_event_start)


def _assert_descendant_cleanup_after_validator_failure() -> None:
    descendant_pids: list[int] = []

    def reject_result(result: dict[str, Any]) -> None:
        payload = _assert_worker_resources(result)
        pid = payload.get("descendant_pid")
        assert isinstance(pid, int) and pid > 0
        descendant_pids.append(pid)
        raise _ExpectedValidatorFailure("exercise unconditional worker cleanup")

    exited = False
    try:
        with pytest.raises(_ExpectedValidatorFailure) as captured:
            _run_worker(
                "meta-descendant-cleanup",
                validator=reject_result,
                cleanup_fault="signal-after",
            )
        assert getattr(captured.value, "__notes__", []) == [
            "worker cleanup error: _InjectedHarnessFailure('signal-after')"
        ]
        assert len(descendant_pids) == 1
        exited = _wait_for_process_exit(descendant_pids[0])
    finally:
        for pid in descendant_pids:
            if _process_is_running(pid):
                _force_kill_pid(pid)
            assert not _process_is_running(pid)
    assert exited, f"worker descendant survived tree cleanup: {descendant_pids[0]}"


def _run_subprocess_body(case_id: str) -> None:
    result = _run_worker(case_id)
    callback_case = case_id in _CALLBACK_SUBPROCESS_IDS
    payload = _assert_worker_resources(
        result,
        wall_limit_s=_CALLBACK_WALL_LIMIT_S if callback_case else _SUBPROCESS_WALL_LIMIT_S,
    )
    if case_id in _PUBLIC_CASE_PAIRS:
        pair = _PUBLIC_CASE_PAIRS[case_id]
        expected_ownership = _expected_pair_public_ownership(pair)
        assert payload == {
            "target": {
                "public_ownership": expected_ownership,
                "endpoints": [list(endpoint) for endpoint in pair.target_endpoints],
                "events": [],
            },
            "control": {
                "public_ownership": expected_ownership,
                "endpoints": [list(endpoint) for endpoint in pair.control_endpoints],
                "events": [],
            },
        }
    elif case_id == "exact1m-callback-p01-depth-4096":
        assert payload == {"callback_count": 1, "events": []}
    elif case_id == "exact1m-callback-g01-depth-4097":
        assert payload["callback_count"] <= _SPARSE_ENTRY_LIMIT
        assert payload["events"] == [_callable_event()]
    else:
        assert payload == {"callback_count": 1, "events": []}


def _event_snapshot(kind: str) -> list[dict[str, object]]:
    if kind == "summary":
        interpreter, owner, state, context = _summary_array(_SPARSE_ENTRY_LIMIT)
        _summary_write(
            interpreter,
            owner,
            state,
            str(_SPARSE_ENTRY_LIMIT),
            endpoint_module._FlowSummaryValue("string", "boundary"),
        )
        return _events(context)
    if kind == "legacy":
        detector, context = _detector_with_context()
        array = _legacy_array(detector, _SPARSE_ENTRY_LIMIT)
        state = array.get("state")
        assert isinstance(state, dict)
        detector._flow_write_array_member(
            state,
            str(_SPARSE_ENTRY_LIMIT),
            detector._flow_static_number(1),
            guaranteed=True,
            delete=False,
        )
        return _events(context)
    interpreter, state, root, context = _callback_width(_SPARSE_ENTRY_LIMIT + 1)
    interpreter._callback_values(root, state)
    return _events(context)


@pytest.mark.parametrize("case", [pytest.param(case, id=case.case_id) for case in _CASES])
def test_exact1m_sparse_and_callback_resource_contract(case: _Case) -> None:
    runner = _DIRECT_RUNNERS.get(case.case_id)
    if runner is not None:
        runner()
        return
    _run_subprocess_body(case.case_id)


def test_exact1m_oracle_shape_identity_and_canonical_design() -> None:
    case_ids = [case.case_id for case in _CASES]

    def fixture_bytes(case: _Case) -> bytes:
        pair = _PUBLIC_CASE_PAIRS.get(case.case_id)
        if pair is None:
            return case.fixture.encode("utf-8")
        return json.dumps(
            [pair.target, pair.control, pair.node_flags],
            separators=(",", ":"),
        ).encode("utf-8")

    fixture_hashes = [hashlib.sha256(fixture_bytes(case)).hexdigest() for case in _CASES]
    canonical = json.dumps(
        list(zip(case_ids, fixture_hashes, strict=True)),
        separators=(",", ":"),
    ).encode("utf-8")
    pair_canonical = json.dumps(
        [
            [
                case_id,
                hashlib.sha256(pair.target.encode("utf-8")).hexdigest(),
                hashlib.sha256(pair.control.encode("utf-8")).hexdigest(),
            ]
            for case_id, pair in _PUBLIC_PAIRS.items()
        ],
        separators=(",", ":"),
    ).encode("utf-8")

    assert len(_CASES) == 28
    assert len(_CURRENT_PASS_IDS) == 6
    assert len(_CURRENT_FAIL_IDS) == 22
    assert _CURRENT_PASS_IDS.isdisjoint(_CURRENT_FAIL_IDS)
    assert _CURRENT_PASS_IDS | _CURRENT_FAIL_IDS == set(case_ids)
    assert len(case_ids) == len(set(case_ids)) == 28
    assert len(fixture_hashes) == len(set(fixture_hashes)) == 28
    assert all(len(digest) == 64 and digest == digest.lower() for digest in fixture_hashes)
    assert len(canonical) == _CANONICAL_DESIGN_BYTES
    assert hashlib.sha256(canonical).hexdigest().upper() == _CANONICAL_DESIGN_SHA256
    assert len(pair_canonical) == _PUBLIC_PAIR_CANONICAL_BYTES
    assert hashlib.sha256(pair_canonical).hexdigest().upper() == _PUBLIC_PAIR_CANONICAL_SHA256
    public_sources = [source for pair in _PUBLIC_PAIRS.values() for source in pair[:2]]
    assert len(public_sources) == len(set(public_sources)) == 18


def test_exact1m_public_projection_no_exception_and_resource_contract() -> None:
    _assert_worker_cleanup_error_paths()
    _assert_descendant_cleanup_after_validator_failure()
    payload = _assert_worker_resources(_run_worker("meta-public-projection"))
    expected = {
        case_id: {
            "public_ownership": [0, 0],
            "endpoints": [[_LIVE_ENDPOINT, "high"]],
            "events": [],
        }
        for case_id in (
            "unicode-write",
            "unicode-define",
            "long-write",
            "long-define",
            "write-read-delete-100000",
            "length-100001",
            "define-100000",
        )
    }
    for case_id, pair in _PUBLIC_CASE_PAIRS.items():
        expected_ownership = _expected_pair_public_ownership(pair)
        expected[case_id] = {
            "target": {
                "public_ownership": expected_ownership,
                "endpoints": [list(endpoint) for endpoint in pair.target_endpoints],
                "events": [],
            },
            "control": {
                "public_ownership": expected_ownership,
                "endpoints": [list(endpoint) for endpoint in pair.control_endpoints],
                "events": [],
            },
        }
    expected["callback-depth-1000"] = {
        "public_ownership": [1, 1],
        "endpoints": [[_DYNAMIC, "low"]],
        "events": [_callable_event(32)],
    }
    assert payload == expected


def test_exact1m_cap_determinism_depth_precedence_and_event_privacy() -> None:
    kinds = ("summary", "legacy", "callback")
    expected = {
        "summary": [_callable_event()],
        "legacy": [_legacy_event()],
        "callback": [_callable_event()],
    }
    forward = {kind: _event_snapshot(kind) for kind in kinds}
    reverse = {kind: _event_snapshot(kind) for kind in reversed(kinds)}
    repeated = {kind: _event_snapshot(kind) for kind in kinds}

    assert forward == reverse == repeated == expected
    canonical_forward = json.dumps(forward, sort_keys=True, separators=(",", ":"))
    assert canonical_forward == json.dumps(reverse, sort_keys=True, separators=(",", ":"))
    assert canonical_forward == json.dumps(repeated, sort_keys=True, separators=(",", ":"))

    depth_snapshot = _public_snapshot(_opaque_callback(_linked_clean(33)))
    assert depth_snapshot == {
        "public_ownership": [1, 1],
        "endpoints": [[_DYNAMIC, "low"]],
        "events": [_callable_event(32)],
    }

    serialized = canonical_forward + json.dumps(
        depth_snapshot,
        sort_keys=True,
        separators=(",", ":"),
    )
    assert _ENCODED not in serialized
    assert _DECODED not in serialized
    assert "intrinsic" not in serialized
    assert "1000000000" not in serialized
    assert "4294967294" not in serialized


if __name__ == "__main__" and len(sys.argv) == 3 and sys.argv[1] == _WORKER_FLAG:
    _worker_main(sys.argv[2])
