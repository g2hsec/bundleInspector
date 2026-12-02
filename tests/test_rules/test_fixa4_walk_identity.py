"""FIX-A4: the endpoint walk's performance changes are output-identical, charge included.

Three quadratic costs were examined: a switch re-blocked every later case on every path (FIX-RX2
R2.6: 24,995,000 block calls on 5,000 cases), every top-level declaration cloned the whole
environment (2,000 NFKC literals), and a 300-method class table was copied with every env clone
(FIX-A2 A2.3). The walk charges the logical size of every clone, so the bound stops every walk at
the same step only if the charge is unchanged; copy-on-write sharing of environments could not be
proven identical and was not shipped, and the walk still clones and charges exactly as before. What
changed is how the walk blocks proven-unreachable code, never what it blocks: a subtree already
blocked on the same site and literal collections is not scanned again, and a switch blocks the later
case tests of a suffix once.

`tests.fixtures.fixa4_differential` runs the walk against the pre-FIX-A4 blocking on the same input;
the meter reading at every charge, the work, the results, the events and the detector's
publications must be identical. The hostile shapes mutate state after it was cloned, capture
mutated bindings, and exercise every control-flow form the switch and statement lists handle.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.rules.detectors import endpoints as endpoint_module
from bundleInspector.rules.detectors.endpoints import EndpointDetector
from tests.fixtures.fixa4_differential import trace_walk

HOSTILE_SHAPES = {
    "mutation_after_clone": (
        'var cfg = {base: "/api/v1", opts: {method: "GET"}};\n'
        "function send(c) { return fetch(c.base + '/items', c.opts); }\n"
        'var alias = cfg; alias.opts.method = "POST"; cfg.base = "/api/v2";\n'
        'if (window.flag) { cfg.opts = {method: "DELETE"}; } else { cfg.opts.method = "PUT"; }\n'
        "send(cfg); send(alias); delete cfg.opts; send(cfg);\n"
    ),
    "closures_capture_mutated_bindings": (
        "function outer() {\n"
        '  var url = "/api/a"; var hits = [];\n'
        "  function inner() { hits.push(url); return fetch(url); }\n"
        '  url = "/api/b";\n'
        '  var bump = function () { url += "/c"; return inner(); };\n'
        "  return [inner, bump, function () { return hits.length; }];\n"
        "}\n"
        "var fns = outer(); fns[0](); fns[1](); fns[0]();\n"
    ),
    "try_finally": (
        "function t(x) {\n"
        '  var u = "/api/t";\n'
        '  try { if (x) { throw new Error("e"); } u = "/api/t/ok"; return fetch(u); }\n'
        '  catch (e) { u = "/api/t/err"; }\n'
        '  finally { fetch(u + "/finally"); }\n'
        "  return fetch(u);\n"
        "}\n"
        "t(window.a); t(0);\n"
    ),
    "labelled_loops": (
        'var path = "/api/loop";\n'
        "outer: for (var i = 0; i < 3; i++) {\n"
        '  for (var j = 0; j < 3; j++) { if (j === 1) continue outer; if (i === 2) break outer; path += "/" + i; }\n'
        "}\n"
        "fetch(path);\n"
        'var k = 0; while (true) { k++; if (k > 2) break; fetch("/api/while/" + k); }\n'
        'do { fetch("/api/do"); } while (false);\n'
        'for (var key in window.map) { if (!key) continue; fetch("/api/in/" + key); }\n'
    ),
    "switch_fallthrough": (
        "function s(x) {\n"
        '  var u = "/api/s";\n'
        "  switch (x) {\n"
        '    case 1: u += "/one";\n'
        '    case 2: u += "/two"; break;\n'
        '    case 3: return fetch("/api/three");\n'
        '    default: u += "/default";\n'
        "  }\n"
        "  return fetch(u);\n"
        "}\n"
        "s(window.x); s(1); s(3);\n"
    ),
    "switch_default_in_the_middle": (
        "function lookup() { return 4; }\n"
        "function d(x) {\n"
        "  switch (x) {\n"
        '    case "a": fetch("/api/a");\n'
        '    default: fetch("/api/default");\n'
        '    case "b": return fetch("/api/b");\n'
        '    case lookup(): fetch("/api/call"); break;\n'
        '    case "lit" + "eral": fetch("/api/literal");\n'
        "  }\n"
        '  return fetch("/api/after");\n'
        "}\n"
        'd(window.x); d("b"); d("zzz");\n'
    ),
    "switch_duplicate_case_values": (
        "function dup(x) {\n"
        "  switch (x) {\n"
        '    case 1: return fetch("/api/first");\n'
        '    case 1: return fetch("/api/duplicate");\n'
        '    case "1": return fetch("/api/string");\n'
        '    case fetch("/api/in-test"): return null;\n'
        "  }\n"
        '  return fetch("/api/none");\n'
        "}\n"
        "dup(1); dup(window.y); dup(\"1\");\n"
    ),
    "getters_setters": (
        'var o = { _u: "/api/g", get url() { return this._u + "/get"; }, set url(v) { this._u = v; } };\n'
        'o.url = "/api/set"; fetch(o.url);\n'
        'class C { get endpoint() { return "/api/cls"; } set endpoint(v) { fetch(v); } }\n'
        'var c = new C(); fetch(c.endpoint); c.endpoint = "/api/assigned";\n'
        'Object.defineProperty(window, "api", { get: function () { return "/api/defined"; } }); fetch(window.api);\n'
    ),
    "destructuring_defaults": (
        'function q({url = "/api/default", method = "GET"} = {}, [a = "/x", b] = []) { return fetch(url + a, {method}); }\n'
        'q(); q({url: "/api/given"}, ["/y"]);\n'
        'var {p = "/api/p", nested: {deep = "/api/deep"} = {}} = window.cfg || {}; fetch(p); fetch(deep);\n'
        'var [first = "/api/first", ...rest] = window.list || []; fetch(first);\n'
    ),
    "async_and_generators": (
        'async function a1() { var r = await fetch("/api/async"); return r.json(); }\n'
        'function* g() { yield fetch("/api/gen/1"); yield* [fetch("/api/gen/2")]; return fetch("/api/gen/3"); }\n'
        "a1(); for (const v of g()) { if (!v) break; }\n"
        'const arrow = async () => { await null; return fetch("/api/arrow"); }; arrow();\n'
        'async function* ag() { for await (const x of [1]) { yield fetch("/api/agen/" + x); } } ag().next();\n'
    ),
    "class_fields_and_static_blocks": (
        "class S {\n"
        '  static base = "/api/static";\n'
        '  field = S.base + "/field";\n'
        "  #secret = S.base;\n"
        '  static { fetch(S.base + "/block"); S.extra = S.base + "/extra"; }\n'
        "  go() { return fetch(this.field + this.#secret); }\n"
        "}\n"
        "new S().go(); fetch(S.extra);\n"
    ),
    "redeclaration": (
        'var r1 = "/api/r1"; var r1 = r1 + "/again"; fetch(r1);\n'
        'function fn() { return fetch("/api/fn1"); }\n'
        'function fn() { return fetch("/api/fn2"); }\n'
        "fn();\n"
        'let l = "/api/let"; { let l = "/api/inner"; fetch(l); } fetch(l);\n'
        'var fetchAlias = fetch; var fetchAlias = function (u) { return u; }; fetchAlias("/api/shadowed");\n'
    ),
    # The three targets, small.
    "switch_many_cases": (
        "function r(x) { switch (x) {"
        + "".join(f' case {i}: return fetch("/api/v1/c{i}");' for i in range(120))
        + ' default: fetch("/api/v1/none"); } }\nr(window.k);\n'
    ),
    "top_level_declarations": "".join(
        f'var v{i} = "{chr(0xFDFA) * 3}/path{i}";\n' for i in range(150)
    ) + "fetch(v0 + v149);\n",
    "class_method_table": (
        "class Api {\n  constructor(http) { this.http = http; }\n"
        + "".join(f'  m{i}(b) {{ return this.http.post("/api/m{i}", b); }}\n' for i in range(40))
        + "}\n"
    ),
}


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
@pytest.mark.parametrize("name", sorted(HOSTILE_SHAPES))
def test_the_walk_is_identical_to_the_reference_walk(name: str, hinted: bool) -> None:
    source = HOSTILE_SHAPES[name]
    optimized = trace_walk(source, hinted=hinted)
    reference = trace_walk(source, hinted=hinted, reference=True)
    assert optimized.meter, "the walk charged nothing: the shape does not exercise it"
    assert optimized.meter == reference.meter
    assert optimized.work == reference.work
    assert optimized.rows == reference.rows
    assert optimized.events == reference.events
    assert optimized.publications == reference.publications


def test_a_bounded_walk_stops_at_the_same_charge() -> None:
    # The bound cuts both walks at the same step: same readings, same notes, same rows.
    source = HOSTILE_SHAPES["top_level_declarations"]
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(endpoint_module, "_MAX_HTTP_FLOW_WORK", 2_000)
        optimized = trace_walk(source)
        reference = trace_walk(source, reference=True)
    assert optimized.work > 2_000
    assert optimized == reference


_EXACT_MATCH_THEN_BOUND = (
    "function pick() {\n"
    '  var x = "one";\n'
    "  switch (x) {\n"
    '    case "one": return fetch("/api/one");\n'
    '    case "two": return fetch("/api/two");\n'
    '    case "three": return fetch("/api/three");\n'
    '    case "four": fetch("/api/four"); break;\n'
    "  }\n"
    "}\n"
    "pick();\n"
) + "".join(f'var d{i} = "/api/decl/{i}";\n' for i in range(120))


@pytest.mark.parametrize("bound", [1_500, 3_000])
def test_explicit_blocks_survive_an_abandoned_walk(bound: int) -> None:
    # The exact match never evaluates the later case tests: only the path's blocks prove them dead.
    # The walk then exhausts its bound, which releases every tentative marker, so the proof that
    # remains is exactly what the blocks recorded - every later test and body, each block counted.
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(endpoint_module, "_MAX_HTTP_FLOW_WORK", bound)
        optimized = trace_walk(_EXACT_MATCH_THEN_BOUND)
        reference = trace_walk(_EXACT_MATCH_THEN_BOUND, reference=True)
    assert optimized == reference
    (dead,) = [entry[1] for entry in optimized.publications if entry[0] == "_dead_endpoint_literal_locations"]
    assert {(5, 9), (6, 9), (7, 9), (5, 29), (6, 31), (7, 23)} <= {tuple(location) for location in dead}


# ------------------------------------------------------------------------- subtree blocking


def _call(line: int) -> dict[str, Any]:
    return {
        "type": "CallExpression",
        "callee": {"type": "Identifier", "name": "fetch", "loc": {"start": {"line": line, "column": 0}}},
        "arguments": [{"type": "Literal", "value": "/api/x", "loc": {"start": {"line": line, "column": 6}}}],
        "loc": {"start": {"line": line, "column": 0}},
    }


def _flow() -> dict[str, Any]:
    return {"call_info": {}, "dead_literal_locations": set()}


def test_a_repeated_block_on_the_same_collections_is_skipped_and_changes_nothing() -> None:
    detector = EndpointDetector()
    flow = _flow()
    node = {"type": "ExpressionStatement", "expression": _call(3)}
    detector._flow_block_subtree_http_calls(node, flow)
    snapshot = (dict(flow["call_info"]), set(flow["dead_literal_locations"]))
    assert snapshot == ({(3, 0): {"blocked": True}}, {(3, 6)})
    scanned: list[Any] = []
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(detector, "_iter_nodes", lambda value: scanned.append(value) or iter(()))
        detector._flow_block_subtree_http_calls(node, flow)
    assert scanned == []
    assert (dict(flow["call_info"]), set(flow["dead_literal_locations"])) == snapshot


def test_a_block_is_redone_on_collections_a_transaction_swapped_in_or_restored() -> None:
    detector = EndpointDetector()
    flow = _flow()
    first = {"type": "ExpressionStatement", "expression": _call(3)}
    second = {"type": "ExpressionStatement", "expression": _call(5)}
    detector._flow_block_subtree_http_calls(first, flow)
    original = {key: flow[key] for key in ("call_info", "dead_literal_locations")}
    # A transaction stages fresh collections (here: empty ones) ...
    flow["call_info"], flow["dead_literal_locations"] = {}, set()
    detector._flow_block_subtree_http_calls(first, flow)
    detector._flow_block_subtree_http_calls(second, flow)
    assert set(flow["call_info"]) == {(3, 0), (5, 0)}
    # ... and its rollback restores the originals, which never saw the second block.
    flow.update(original)
    detector._flow_block_subtree_http_calls(second, flow)
    assert set(flow["call_info"]) == {(3, 0), (5, 0)}
    assert flow["dead_literal_locations"] == {(3, 6), (5, 6)}


@pytest.mark.parametrize("swapped", ["call_info", "dead_literal_locations"])
def test_nothing_recorded_on_swapped_out_collections_carries_over(swapped: str) -> None:
    # Blocked subtrees and a switch's blocked case-test suffix share one record per collections.
    detector = EndpointDetector()
    flow = _flow()
    node = {"type": "ExpressionStatement", "expression": _call(3)}
    switch = {"type": "SwitchStatement", "cases": []}
    detector._flow_block_subtree_http_calls(node, flow)
    record = detector._flow_blocked_subtrees(flow)
    record[(EndpointDetector._FLOW_LATER_CASE_TESTS_KEY, id(switch))] = (1, switch)
    assert detector._flow_blocked_subtrees(flow) is record
    flow[swapped] = {} if swapped == "call_info" else set()
    assert detector._flow_blocked_subtrees(flow) == {}


def test_a_switch_records_its_blocked_case_tests_once_in_the_shared_record() -> None:
    records: list[dict[Any, Any]] = []
    native = EndpointDetector._flow_blocked_subtrees

    def observed(self: EndpointDetector, flow: dict[str, Any]) -> dict[Any, Any]:
        blocked = native(self, flow)
        if not any(blocked is seen for seen in records):
            records.append(blocked)
        return blocked

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(EndpointDetector, "_flow_blocked_subtrees", observed)
        observed_walk = trace_walk(HOSTILE_SHAPES["switch_many_cases"])
    assert observed_walk == trace_walk(HOSTILE_SHAPES["switch_many_cases"], reference=True)
    entries = [
        value
        for record in records
        for key, value in record.items()
        if isinstance(key, tuple) and key[0] == EndpointDetector._FLOW_LATER_CASE_TESTS_KEY
    ]
    # Every one of the 121 paths runs (the discriminant is unknown); the first blocks the tests
    # of the 120 cases after it, and no later path blocks one of them again.
    assert [(start, switch["type"]) for start, switch in entries] == [(1, "SwitchStatement")]


def test_a_final_site_state_is_never_replaced_by_a_repeated_block() -> None:
    detector = EndpointDetector()
    flow = _flow()
    node = {"type": "ExpressionStatement", "expression": _call(7)}
    detector._flow_tentatively_block_subtree_http_calls(node, flow)
    assert flow["call_info"][(7, 0)] == {"blocked": True, "tentative": True}
    detector._flow_block_subtree_http_calls(node, flow)
    flow["call_info"][(7, 0)] = {"kind": "fetch", "url": "/api/x"}  # a request registered later
    detector._flow_block_subtree_http_calls(node, flow)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(detector, "_flow_blocked_subtrees", lambda current: {})  # the reference: no record
        detector._flow_block_subtree_http_calls(node, flow)
    assert flow["call_info"][(7, 0)] == {"kind": "fetch", "url": "/api/x"}


def test_a_replaced_block_method_receives_every_original_call() -> None:
    # Only the native method skips: an override sees the calls the walk always made.
    source = HOSTILE_SHAPES["switch_many_cases"]
    calls: list[int] = []
    detector = EndpointDetector()
    native = EndpointDetector._flow_block_subtree_http_calls

    def counting(node: Any, flow: dict[str, Any]) -> None:
        calls.append(id(node))
        native(detector, node, flow)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(detector, "_flow_block_subtree_http_calls", counting)
        counted = trace_walk(source, detector=detector)
    assert counted == trace_walk(source)
    # 120 matching paths: every path blocks the tests after it and the statements after its return.
    assert len(calls) >= 2 * sum(range(120))


def test_each_walk_starts_without_an_earlier_walks_block_record() -> None:
    detector = EndpointDetector()
    records: list[tuple[int, bool]] = []
    created: list[Any] = []
    native = EndpointDetector._flow_blocked_subtrees

    def observed(self: EndpointDetector, flow: dict[str, Any]) -> dict[int, Any]:
        records.append((id(flow), EndpointDetector._FLOW_BLOCKED_SUBTREES_SLOT in flow))
        blocked = native(self, flow)
        created.append(flow[EndpointDetector._FLOW_BLOCKED_SUBTREES_SLOT])
        return blocked

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(EndpointDetector, "_flow_blocked_subtrees", observed)
        first = trace_walk(HOSTILE_SHAPES["switch_duplicate_case_values"], detector=detector)
        boundary = len(records)
        second = trace_walk(HOSTILE_SHAPES["switch_default_in_the_middle"], detector=detector)
    assert boundary and len(records) > boundary
    # The record lives in the walk's flow, never on the detector: the second file's first block
    # finds no record, and a fresh detector produces the same walk.
    assert records[boundary][1] is False
    assert not any(value is record for value in vars(detector).values() for record in created)
    assert second == trace_walk(HOSTILE_SHAPES["switch_default_in_the_middle"])
    assert first == trace_walk(HOSTILE_SHAPES["switch_duplicate_case_values"])
