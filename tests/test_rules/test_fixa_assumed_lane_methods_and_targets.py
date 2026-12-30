"""FIX-A R1-01 / R1-02 / R1-20: verbs and targets of syntax-lane requests.

The assumed lane (and the candidate lane) publish what the request-site inventory resolved:
an unresolved verb is `UNKNOWN`, never the resolver's internal sentinel; a verb or target
that is one of several values (a conditional, a variable the code rewrites) is one row per
value, as the provenance walk reports such sites; equal branches stay one row.
"""

from __future__ import annotations

import json

import pytest

from bundleInspector.rules import source_syntax
from tests.fixtures.wpa_lane_support import analyze, assumed, candidates, lane_a

_SENTINEL = "__JSFINDER_BLOCKED__"
_CHUNK = "(self.webpackChunkapp = self.webpackChunkapp || []).push([[1], { 7: function(e, t, n){ %s } }]);\n"
_NOISE = "window.someSdk.init(function(cb){ cb(); });\n"


def _no_sentinel(results: list) -> None:
    for result in results:
        dumped = json.dumps(
            {
                "title": result.title, "description": result.description,
                "value": result.extracted_value, "tags": list(result.tags or ()),
                "metadata": result.metadata,
            },
            default=str,
        )
        assert _SENTINEL not in dumped and _SENTINEL.lower() not in dumped, dumped[:300]


@pytest.mark.parametrize(
    "source",
    [
        _CHUNK % 't.save = function(o){ return fetch("/orders/save", { method: o.id ? "PUT" : "POST", body: JSON.stringify(o) }); };',
        _NOISE + 'function save(o){ return fetch("/orders/save2", { method: o.id ? "PUT" : "POST" }); }\n',
        _NOISE + 'export function save(o){ var m = o.id ? "PUT" : "POST"; return fetch("/orders/op4", { method: m }); }\n',
        _NOISE + 'export function save(o){ return fetch(new Request("/orders/rq3", { method: o.id ? "PUT" : "POST" })); }\n',
        _CHUNK % 't.go = function(o){ var x = new XMLHttpRequest(); x.open(o.id ? "PUT" : "POST", "/orders/save8"); x.send(); };',
    ],
    ids=["chunk-fetch", "noise-fetch", "variable", "request-ctor", "xhr"],
)
def test_conditional_verb_is_one_row_per_verb_and_never_the_sentinel(source: str) -> None:
    results, _ = analyze(source)
    _no_sentinel(results)
    rows = assumed(results)
    assert {method for _target, method in rows} == {"PUT", "POST"}
    assert len({target for target, _method in rows}) == 1
    for result in results:
        if result.value_type == "api_endpoint":
            assert result.metadata["request_contract"]["method"] in {"PUT", "POST"}
            assert result.title.startswith(("API Endpoint: PUT ", "API Endpoint: POST "))


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ('var m = "PUT"; m = "DELETE"; fetch("/orders/m1", { method: m });', {("/orders/m1", "DELETE")}),
        (
            'var m = "GET"; if (e.del) { m = "DELETE"; } fetch("/orders/m4", { method: m });',
            {("/orders/m4", "GET"), ("/orders/m4", "DELETE")},
        ),
        (
            'var m = "GET"; m = "POST"; var x = new XMLHttpRequest(); x.open(m, "/orders/m12"); x.send();',
            {("/orders/m12", "POST")},
        ),
        ('var m = "get"; m = "delete"; axios({ url: "/orders/m13", method: m });', {("/orders/m13", "DELETE")}),
        ('var m = "GET"; m = "PUT"; fetch(new Request("/orders/m14", { method: m }));', {("/orders/m14", "PUT")}),
        # The declaration initializer alone is not the verb once the code rewrites it.
        (
            't.removeOrder = function (id, soft) { var method = "GET"; if (!soft) { method = "DELETE"; } '
            'return fetch("/orders/" + id, { method: method }); };',
            {("/orders/${...}", "GET"), ("/orders/${...}", "DELETE")},
        ),
    ],
    ids=["straight-line", "if-branch", "xhr", "axios", "request-ctor", "reviewer-d13"],
)
def test_rewritten_verb_follows_the_definitions_that_reach_the_call(body: str, expected: set) -> None:
    results, _ = analyze(_CHUNK % body)
    _no_sentinel(results)
    assert set(assumed(results)) == expected


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            'export function removeOrder(id, soft) { var method = "GET"; if (!soft) { method = "DELETE"; } '
            'return fetch("/orders/" + id, { method: method }); }\n',
            {("/orders/${...}", "GET"), ("/orders/${...}", "DELETE")},
        ),
        (
            'export function patchUser(u, full) { let verb = "PATCH"; if (full) verb = "PUT"; '
            "return fetch(`/users/${u.id}/profile`, { method: verb }); }\n",
            {("/users/${...}/profile", "PATCH"), ("/users/${...}/profile", "PUT")},
        ),
        (
            'export function send(id, del) { var m = "GET"; if (del) { m = "DELETE"; } '
            'var x = new XMLHttpRequest(); x.open(m, "/items/" + id); x.send(); }\n',
            {("/items/${...}", "GET"), ("/items/${...}", "DELETE")},
        ),
        (
            'import axios from "axios";\nexport function act(id, del) { var m = "get"; if (del) { m = "delete"; } '
            'return axios({ url: "/things/" + id, method: m }); }\n',
            {("/things/${...}", "GET"), ("/things/${...}", "DELETE")},
        ),
    ],
    ids=["reviewer-d13b", "template", "xhr", "axios"],
)
def test_authenticated_rows_keep_their_target_when_the_verb_has_alternatives(source: str, expected: set) -> None:
    # One syntax site per verb of the same call: they share the call's target projection,
    # so the authenticated rows keep `/orders/${...}` instead of collapsing to `${dynamic}`.
    results, _ = analyze(source)
    assert assumed(results) == []
    assert set(lane_a(results)) == expected


def test_verb_written_in_another_function_is_unknown() -> None:
    results, _ = analyze(_CHUNK % (
        'var m = "GET"; t.setMethod = function(x){ m = x; }; '
        't.go = function(){ return fetch("/orders/m8", { method: m }); };'
    ))
    # Which definition reaches the read depends on the order of calls: never the stale
    # initializer alone, and no value the program may not hold there.
    assert assumed(results) == [("/orders/m8", "UNKNOWN")]


def test_target_written_in_another_function_is_not_listed_as_alternatives() -> None:
    results, _ = analyze(
        'let f,set;{let x="/orders/stale";f=()=>fetch(x);set=()=>{x="/orders/after"}}set();f();'
    )
    targets = {target for target, _method in assumed(results)}
    assert "/orders/stale" not in targets


@pytest.mark.parametrize(
    "method_expression",
    ['m || "POST"', "`${m}`", "o.method", "pick(o)", "METHODS[o.kind]"],
)
def test_verb_that_is_not_one_of_known_values_is_unknown(method_expression: str) -> None:
    results, _ = analyze(_CHUNK % (
        f't.go = function(m, o){{ return fetch("/orders/u1", {{ method: {method_expression} }}); }};'
    ))
    _no_sentinel(results)
    assert assumed(results) == [("/orders/u1", "UNKNOWN")]


def test_constant_verb_is_unchanged() -> None:
    results, _ = analyze(_CHUNK % 'var m = "PATCH"; fetch("/orders/m7", { method: m });')
    assert assumed(results) == [("/orders/m7", "PATCH")]


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (
            't.go = function(o){ return fetch(o.id ? "/orders/update" : "/orders/create", { method: "POST" }); };',
            {("/orders/update", "POST"), ("/orders/create", "POST")},
        ),
        (
            't.go = function(o){ var u = o.id ? "/orders/u5" : "/orders/c5"; return fetch(u, { method: "POST" }); };',
            {("/orders/u5", "POST"), ("/orders/c5", "POST")},
        ),
        (
            't.go = function(o){ var u = "/orders/a6"; if (o.x) { u = "/orders/b6"; } return fetch(u); };',
            {("/orders/a6", "GET"), ("/orders/b6", "GET")},
        ),
    ],
    ids=["conditional", "conditional-variable", "rewritten-variable"],
)
def test_conditional_target_is_one_row_per_alternative(body: str, expected: set) -> None:
    results, _ = analyze(_CHUNK % body)
    assert set(assumed(results)) == expected
    for result in results:
        if result.value_type == "api_endpoint":
            assert result.metadata.get("request_target_conditional") is True
            assert "${dynamic}" not in result.extracted_value


def test_constant_test_keeps_only_the_live_branch() -> None:
    results, _ = analyze(_CHUNK % 't.go = function(){ return fetch(true ? "/orders/live" : "/orders/dead"); };')
    assert assumed(results) == [("/orders/live", "GET")]


def test_equal_branches_stay_one_row() -> None:
    results, _ = analyze(_CHUNK % 't.go = function(o){ return fetch(o.a ? "/orders/same" : "/orders/same"); };')
    assert assumed(results) == [("/orders/same", "GET")]


def test_candidate_lane_also_reports_each_target_alternative() -> None:
    # An in-file wrapper of fetch keeps the sites in Lane B; each target is its own candidate.
    results, _ = analyze(
        "const nativeFetch = window.fetch;\n"
        "window.fetch = (...a) => nativeFetch(...a);\n"
        'export function go(o){ return fetch(o.id ? "/orders/cand-a" : "/orders/cand-b"); }\n'
    )
    assert lane_a(results) == []
    assert {row[0] for row in candidates(results)} == {"/orders/cand-a", "/orders/cand-b"}


def test_definition_flow_budget_degrades_to_the_previous_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    source = _CHUNK % 'var m = "PUT"; if (cold) m = "DELETE"; fetch("/orders/budget", { method: m });'
    results, _ = analyze(source)
    assert assumed(results) == [("/orders/budget", "PUT"), ("/orders/budget", "DELETE")]
    monkeypatch.setattr(source_syntax, "_FLOW_WORK_FLOOR", 1)
    monkeypatch.setattr(source_syntax, "_FLOW_WORK_PER_NODE", 0)
    results, _ = analyze(source)
    # The site is kept; only the refinement is abandoned.
    assert assumed(results) == [("/orders/budget", "UNKNOWN")]


def test_verb_destructured_from_a_constant_table_is_resolved() -> None:
    results, _ = analyze(
        'window.boot=1;const verbs = {write: "PUT"}; const {write: m} = verbs;'
        'export function go(){ return fetch("/orders/destructured", {method: m}); }'
    )
    assert assumed(results) == [("/orders/destructured", "PUT")]


def test_verb_destructured_from_a_written_table_is_unknown() -> None:
    results, _ = analyze(
        'window.boot=1;const verbs = {write: "PUT"}; verbs.write = x; const {write: m} = verbs;'
        'export function go(){ return fetch("/orders/destructured-written", {method: m}); }'
    )
    assert assumed(results) == [("/orders/destructured-written", "UNKNOWN")]
