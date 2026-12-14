"""axios writes `params` with its own serializer; fetch has no `params` (request reconstruction, F02).

axios (1.x, and the 0.x line since `AxiosURLSearchParams`) serializes ``params`` through
``toFormData`` with ``metaTokens: true, dots: false, indexes: false``:

- ``build`` skips null and undefined members and trims string keys.
- At the top level, a key ending in ``{}`` takes the JSON of its value. A flat array, or any array
  under a key ending in ``[]``, writes one ``key[]`` entry per item that is not null or undefined.
- Other plain objects and arrays are walked with bracket keys (``a[b][0]``).

A ``paramsSerializer`` changes all of that, and other clients have serializers of their own. Their
array and object values stay placeholders. ``fetch`` has no ``params`` option at all. The copy
URL appends every param to the URL's own query, as axios does.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.core.url_program import JsArray, JsObject
from bundleInspector.reporter.poc import NamedValue, _with_query, request_model, request_url
from bundleInspector.rules.request_reconstruction import (
    AXIOS_PARAMS_ASSUMPTION,
    MAX_BODY_DEPTH,
    MAX_NAMED_VALUES,
    PARAMS_SERIALIZATION_REASON,
    ParamsNotReproduced,
    _request_value_shape,
    axios_param_pairs,
    resolve_request_values,
)
from bundleInspector.storage.models import Finding
from tests.fixtures.wpa_lane_support import analyze
from tests.test_correlator.test_member_path_linker import PAGE, A, B, _reconstruction, _Run
from tests.test_correlator.test_member_path_linker import _request as _linked_request
from tests.test_rules.test_global_request_values import _request

PARAM_OMITTED = ["null", "undefined"]


def _query(reconstruction: dict[str, Any]) -> list[tuple[str, str, str]]:
    return [(item["name"], item["value"], item["source"]) for item in reconstruction["query"]]


def _parts(source: str) -> tuple[dict[str, Any], dict[str, Any]]:
    finding = _request(source)
    return finding.metadata["request_reconstruction"], finding.metadata["request_contract"]


def test_the_names_match_the_documentation() -> None:
    assert AXIOS_PARAMS_ASSUMPTION == "axios_default_params_serializer"
    assert PARAMS_SERIALIZATION_REASON == "params_serialization"


def test_axios_writes_one_bracket_entry_per_item_of_a_flat_array() -> None:
    reconstruction, contract = _parts(
        'axios.get("/api/a", {params: {ids: [1, 2], s: "x", t: [true, "a b"]}});',
    )

    assert _query(reconstruction) == [
        ("ids[]", "1", "literal"), ("ids[]", "2", "literal"), ("s", "x", "literal"),
        ("t[]", "true", "literal"), ("t[]", "a b", "literal"),
    ]
    assert reconstruction["analysis_assumptions"] == [AXIOS_PARAMS_ASSUMPTION]
    assert reconstruction["placeholders"] == []
    # The contract keeps the value the code gives each param.
    assert contract["query_params"] == {"ids": "array", "s": "x", "t": "array"}


def test_axios_walks_objects_and_nested_arrays_with_bracket_keys() -> None:
    reconstruction, _contract = _parts(
        'axios.get("/api/b", {params: {filter: {a: 1, b: "z"}, items: [{a: 1}, {a: 2}], '
        'nested: {ids: [1, 2], deep: {x: true}}}});',
    )

    assert [(name, value) for name, value, _source in _query(reconstruction)] == [
        ("filter[a]", "1"), ("filter[b]", "z"), ("items[0][a]", "1"), ("items[1][a]", "2"),
        ("nested[ids][0]", "1"), ("nested[ids][1]", "2"), ("nested[deep][x]", "true"),
    ]
    assert reconstruction["analysis_assumptions"] == [AXIOS_PARAMS_ASSUMPTION]


def test_axios_skips_null_items_and_writes_nothing_for_empty_values() -> None:
    reconstruction, _contract = _parts(
        'axios.get("/api/c", {params: {ids: [1, null, 2, undefined], e: [], o: {}, '
        'n: {a: null, b: undefined, c: 0}, m: [[1], null, {k: null}, {k: 2}]}});',
    )

    # A null item of an array that is not flat keeps its index for the items after it.
    assert [(name, value) for name, value, _source in _query(reconstruction)] == [
        ("ids[]", "1"), ("ids[]", "2"), ("n[c]", "0"), ("m[0][0]", "1"), ("m[3][k]", "2"),
    ]


def test_axios_key_suffixes_and_whitespace() -> None:
    reconstruction, _contract = _parts(
        'axios.get("/api/e", {params: {"ids[]": [1, 2], " sp ": 1, "meta{}": {a: 1, b: [2]}, '
        '"x[]": {a: 1}, "arr[]": [[1, 2], 3], f: {" k ": 1}}});',
    )

    assert [(name, value) for name, value, _source in _query(reconstruction)] == [
        ("ids[]", "1"), ("ids[]", "2"), ("sp", "1"), ("meta{}", '{"a":1,"b":[2]}'), ("x[a]", "1"),
        ("arr[]", "1,2"), ("arr[]", "3"), ("f[k]", "1"),
    ]
    assert reconstruction["analysis_assumptions"] == [AXIOS_PARAMS_ASSUMPTION]

    # Trimming a key is the default serializer's too.
    reconstruction, _contract = _parts('axios.get("/api/w", {params: {" q ": "v"}});')
    assert _query(reconstruction) == [("q", "v", "literal")]
    assert reconstruction["analysis_assumptions"] == [AXIOS_PARAMS_ASSUMPTION]


def test_params_members_follow_javascript_property_semantics() -> None:
    for source, expected in (
        ('axios.get("/api/a", {params: {a: 1, b: 2, a: 3}});', [("a", "3"), ("b", "2")]),
        ('axios.get("/api/b", {params: {b: 1, 2: "x", 1: "y"}});', [("1", "y"), ("2", "x"), ("b", "1")]),
        ('axios.get("/api/f", {params: {a: 1, ...{a: 2}}});', [("a", "2")]),
        ('http.get("/api/o", {params: {a: 1, b: 2, a: 3}});', [("a", "3"), ("b", "2")]),
        ('axios.get("/api/n", {params: {o: {b: 1, 1: 2, b: 3}}});', [("o[1]", "2"), ("o[b]", "3")]),
    ):
        reconstruction, _contract = _parts(source)
        assert [(name, value) for name, value, _source in _query(reconstruction)] == expected, source
    # Scalars written in property order assume nothing about the serializer.
    reconstruction, _contract = _parts('axios.get("/api/a", {params: {a: 1, b: 2, a: 3}});')
    assert reconstruction["analysis_assumptions"] == []


def test_global_arrays_and_objects_take_the_same_serialization() -> None:
    reconstruction, contract = _parts(
        'window.APP_IDS = [3, 4]; window.APP_F = {a: 1, b: [5]}; window.APP_E = [];\n'
        'axios.get("/api/g", {params: {ids: window.APP_IDS, f: window.APP_F, e: window.APP_E, s: "x"}});',
    )

    assert _query(reconstruction) == [
        ("ids[]", "3", "member_path"), ("ids[]", "4", "member_path"),
        ("f[a]", "1", "member_path"), ("f[b][0]", "5", "member_path"), ("s", "x", "literal"),
    ]
    assert [item.get("expr") for item in reconstruction["query"]] == [
        "window.APP_IDS", "window.APP_IDS", "window.APP_F", "window.APP_F", None,
    ]
    assert all(
        "omitted_if" not in item and "params_serializer" not in item for item in reconstruction["query"]
    )
    assert reconstruction["placeholders"] == []
    assert AXIOS_PARAMS_ASSUMPTION in reconstruction["analysis_assumptions"]
    # An array or object is described by its type, as for a literal one.
    assert contract["query_params"] == {"ids": "array", "f": "object", "e": "array", "s": "x"}


def test_a_global_scalar_still_fills_the_param_as_text() -> None:
    reconstruction, contract = _parts(
        'window.APP_N = 5; axios.get("/api/s", {params: {n: window.APP_N}});',
    )

    assert _query(reconstruction) == [("n", "5", "member_path")]
    assert "params_serializer" not in reconstruction["query"][0]
    assert AXIOS_PARAMS_ASSUMPTION not in reconstruction["analysis_assumptions"]
    assert contract["query_params"] == {"n": "5"}


def _structured_placeholder(reconstruction: dict[str, Any], name: str, expr: str) -> None:
    (item,) = [entry for entry in reconstruction["query"] if entry["name"] == name]
    assert item["source"] == "unresolved"
    assert item["expr"] == expr
    (placeholder,) = [entry for entry in reconstruction["placeholders"] if entry["token"] == item["value"]]
    assert placeholder["reason"] == PARAMS_SERIALIZATION_REASON
    assert placeholder["expr"] == expr


def test_a_params_serializer_in_the_file_keeps_structured_values_unresolved() -> None:
    for source in (
        'axios.get("/api/i", {params: {ids: [1, 2], s: "x"}, paramsSerializer: p => qs.stringify(p)});',
        'const api = axios.create({paramsSerializer: {indexes: null}}); '
        'api.get("/api/j", {params: {ids: [1, 2], s: "x"}});',
        'axios.defaults.paramsSerializer = p => qs.stringify(p); axios.get("/api/k", {params: {ids: [1, 2], s: "x"}});',
        'axios.get("/api/l", {params: {ids: [1, 2], s: "x"}, ["paramsSerializer"]: f});',
    ):
        reconstruction, contract = _parts(source)
        assert [(name, source_) for name, _value, source_ in _query(reconstruction)] == [
            ("ids", "unresolved"), ("s", "literal"),
        ], source
        _structured_placeholder(reconstruction, "ids", "[1, 2]")
        assert AXIOS_PARAMS_ASSUMPTION not in reconstruction["analysis_assumptions"], source
        assert contract["query_params"] == {"ids": "array", "s": "x"}, source


def test_other_clients_keep_structured_values_unresolved() -> None:
    reconstruction, _contract = _parts('http.get("/api/l", {params: {ids: [1, 2], s: "x", " k ": 1}});')

    assert [(name, source) for name, _value, source in _query(reconstruction)] == [
        ("ids", "unresolved"), ("s", "literal"), (" k ", "literal"),
    ]
    _structured_placeholder(reconstruction, "ids", "[1, 2]")
    assert reconstruction["analysis_assumptions"] == []


def test_null_and_undefined_have_no_known_spelling_under_another_serializer() -> None:
    # `qs.stringify({n: null})` is `n=`, `URLSearchParams` writes `n=null`: no one spelling.
    for source in (
        'http.get("/api/n", {params: {n: null, u: undefined, b: false, s: "x"}});',
        'axios.get("/api/n", {params: {n: null, u: undefined, b: false, s: "x"}, paramsSerializer: p => qs.stringify(p)});',
    ):
        reconstruction, _contract = _parts(source)
        assert [(name, source_) for name, _value, source_ in _query(reconstruction)] == [
            ("n", "unresolved"), ("u", "unresolved"), ("b", "literal"), ("s", "literal"),
        ], source
        _structured_placeholder(reconstruction, "n", "null")
        _structured_placeholder(reconstruction, "u", "undefined")
        assert reconstruction["query"][2]["value"] == "false"


def test_values_the_default_serializer_cannot_be_reproduced_for_stay_unresolved() -> None:
    reconstruction, _contract = _parts(
        'function go(r) { axios.get("/api/u", {params: {a: [...r, 1], f: function () { return 1; }, s: "x", '
        '"l[]": {length: 1, 0: "a"}}}); }\ngo(window.R);',
    )

    assert [(name, source) for name, _value, source in _query(reconstruction)] == [
        ("a", "unresolved"), ("f", "unresolved"), ("s", "literal"), ("l[]", "unresolved"),
    ]
    _structured_placeholder(reconstruction, "a", "[...r, 1]")
    _structured_placeholder(reconstruction, "f", "function () { return 1; }")
    # `toArray` copies an object with a numeric `length` as an array.
    _structured_placeholder(reconstruction, "l[]", '{length: 1, 0: "a"}')

    # Members or items the analysis cannot list, also where the JSON of a `{}` key would hold them.
    reconstruction, _contract = _parts(
        'function go(r, k) { axios.get("/api/v", {params: {o: {...r, a: 1}, c: {[k]: 1}, '
        '"j{}": [...r, 1], "m{}": {...r}}}); }\ngo(window.R, window.K);',
    )
    assert [(name, source) for name, _value, source in _query(reconstruction)] == [
        ("o", "unresolved"), ("c", "unresolved"), ("j{}", "unresolved"), ("m{}", "unresolved"),
    ]
    _structured_placeholder(reconstruction, "o", "{...r, a: 1}")
    _structured_placeholder(reconstruction, "j{}", "[...r, 1]")
    assert reconstruction["analysis_assumptions"] == ["external_code_preserves_network_globals"]

    # JSON the evaluation cut (its depth limit) is not the member's JSON.
    for depth, written in ((14, True), (15, False)):
        nested = "[" * depth + "1" + "]" * depth
        reconstruction, _contract = _parts('axios.get("/api/d", {params: {"m{}": ' + nested + "}});")
        (item,) = reconstruction["query"]
        assert (item["value"] == nested) is written and (item["source"] == "unresolved") is not written, depth


def test_a_whole_unknown_param_names_its_serializer() -> None:
    reconstruction, _contract = _parts(
        'function go(v, w) { axios.get("/api/m", {params: {ids: v, list: [w, 2]}}); }\ngo(window.Q, window.R);',
    )

    ids, item, two = reconstruction["query"]
    assert (ids["name"], ids["value"]) == ("ids", "{{v}}")
    assert ids["omitted_if"] == PARAM_OMITTED and ids["params_serializer"] == "axios"
    # An item of an array: an array or object there would change the keys of every item.
    assert (item["name"], item["value"]) == ("list[]", "{{w}}")
    assert item["omitted_if"] == PARAM_OMITTED and item["params_serializer"] == "opaque"
    assert (two["name"], two["value"]) == ("list[]", "2")
    assert "params_serializer" not in two

    reconstruction, _contract = _parts(
        'function go(v) { http.get("/api/o", {params: {ids: v, q: "a" + v}}); }\ngo(window.Q);',
    )
    ids, text = reconstruction["query"]
    assert ids["params_serializer"] == "opaque" and "omitted_if" not in ids
    # A string the code builds is sent as its text.
    assert "params_serializer" not in text

    reconstruction, _contract = _parts(
        'function go(v) { axios.get("/api/p", {params: {ids: v}, paramsSerializer: s}); }\ngo(window.Q);',
    )
    assert reconstruction["query"][0]["params_serializer"] == "opaque"


def _filled_reconstruction() -> dict[str, Any]:
    def placeholder(name: str) -> dict[str, Any]:
        return {"token": "{{" + name + "}}", "expr": name, "reason": "external_value", "candidates": []}

    def entry(name: str, token: str, serializer: str | None) -> dict[str, Any]:
        item: dict[str, Any] = {
            "name": name, "value": "{{" + token + "}}", "source": "unresolved", "expr": token,
            "omitted_if": list(PARAM_OMITTED),
        }
        if serializer is not None:
            item["params_serializer"] = serializer
        return item

    return {
        "version": 1,
        "headers": [],
        "query": [
            entry("a", "window.A", "axios"),
            entry("b[]", "window.B", "opaque"),
            {"name": "c", "value": "{{window.C}}", "source": "binding"},
            entry("m{}", "window.M", "axios"),
            entry("e", "window.E", "axios"),
            entry("n", "window.N", "axios"),
        ],
        "body": {"kind": "none", "text": None, "source": "literal", "variants": [], "truncated": False},
        "placeholders": [placeholder(name) for name in ("window.A", "window.B", "window.C", "window.M", "window.E", "window.N")],
        "analysis_assumptions": ["member_path_not_aliased"],
        "limits": {"query_truncated": False, "headers_truncated": False, "placeholders_truncated": False},
    }


def test_the_fill_expands_axios_params_and_keeps_opaque_ones() -> None:
    metadata: dict[str, Any] = {
        "request_reconstruction": _filled_reconstruction(),
        "request_contract": {"query_params": {
            "a": "${window.A}", "b[]": "${window.B}", "c": "${window.C}", "m{}": "unknown", "e": "unknown",
            "n": "unknown",
        }},
    }
    fill = resolve_request_values(metadata, {
        "{{window.A}}": [JsArray((3, None, JsObject(((" k ", "v"), ("z", JsArray(()))))))],
        "{{window.B}}": [JsArray((1, 2))],
        "{{window.C}}": [JsArray((1, 2))],
        "{{window.M}}": [JsObject((("k", "v"),))],
        "{{window.E}}": [JsArray(())],
        "{{window.N}}": [7],
    })

    reconstruction = metadata["request_reconstruction"]
    assert _query(reconstruction) == [
        ("a[0]", "3", "member_path"), ("a[2][k]", "v", "member_path"),
        ("b[]", "{{window.B}}", "unresolved"),
        ("c", "1,2", "member_path"),
        ("m{}", '{"k":"v"}', "member_path"),
        ("n", "7", "member_path"),
    ]
    a0, a2, opaque, _c, m, n = reconstruction["query"]
    assert a0["expr"] == a2["expr"] == "window.A"
    assert all("omitted_if" not in item and "params_serializer" not in item for item in (a0, a2, m, n))
    assert opaque["params_serializer"] == "opaque"
    assert fill.filled == {
        "{{window.A}}": ("query",), "{{window.C}}": ("query",), "{{window.E}}": ("query",),
        "{{window.M}}": ("query",), "{{window.N}}": ("query",),
    }
    assert fill.listed == frozenset({"{{window.B}}"})
    (kept,) = reconstruction["placeholders"]
    assert kept["token"] == "{{window.B}}" and kept["candidates"] == ["[1,2]"]
    assert reconstruction["analysis_assumptions"] == [AXIOS_PARAMS_ASSUMPTION, "member_path_not_aliased"]
    assert metadata["request_contract"]["query_params"] == {
        "a": "array", "b[]": "${window.B}", "c": "1,2", "m{}": "object", "e": "array", "n": "7",
    }


def test_the_fill_of_a_scalar_assumes_nothing() -> None:
    metadata: dict[str, Any] = {"request_reconstruction": _filled_reconstruction()}
    resolve_request_values(metadata, {"{{window.A}}": ["x"], "{{window.B}}": [False]})

    reconstruction = metadata["request_reconstruction"]
    assert _query(reconstruction)[:2] == [("a", "x", "member_path"), ("b[]", "false", "member_path")]
    assert reconstruction["analysis_assumptions"] == ["member_path_not_aliased"]


def test_the_fill_keeps_null_without_a_known_spelling_as_a_candidate() -> None:
    reconstruction = _filled_reconstruction()
    # Another client's param: null has no one spelling.
    del reconstruction["query"][1]["omitted_if"]
    metadata: dict[str, Any] = {"request_reconstruction": reconstruction}
    fill = resolve_request_values(metadata, {"{{window.B}}": [None]})

    assert _query(reconstruction)[1] == ("b[]", "{{window.B}}", "unresolved")
    assert fill.filled == {}
    assert fill.listed == frozenset({"{{window.B}}"})
    candidates = {item["token"]: item["candidates"] for item in reconstruction["placeholders"]}
    assert candidates["{{window.B}}"] == ["null"]
    assert reconstruction["analysis_assumptions"] == ["member_path_not_aliased"]


def test_the_serializer_bounds_its_walk() -> None:
    deep: Any = 1
    for _ in range(MAX_BODY_DEPTH + 1):
        deep = JsArray((deep, JsArray(())))
    with pytest.raises(ParamsNotReproduced):
        axios_param_pairs("a", deep, _request_value_shape)
    pairs = axios_param_pairs("a", JsArray(tuple(range(100))), _request_value_shape)
    assert pairs.cut and len(pairs.pairs) == MAX_NAMED_VALUES + 1 and pairs.structured
    assert axios_param_pairs("a", None, _request_value_shape).pairs == []


def test_the_fill_cuts_a_value_with_too_many_members() -> None:
    metadata: dict[str, Any] = {"request_reconstruction": _filled_reconstruction()}
    members = tuple((f"k{index}", JsObject(())) for index in range(1100))
    fill = resolve_request_values(metadata, {"{{window.A}}": [JsObject(members)]})

    reconstruction = metadata["request_reconstruction"]
    # No member writes an entry, but the walk stops before it has seen them all.
    assert [item["name"] for item in reconstruction["query"]] == ["b[]", "c", "m{}", "e", "n"]
    assert fill.filled == {"{{window.A}}": ("query",)}
    assert reconstruction["limits"]["query_truncated"] is True


def test_the_fill_keeps_the_query_limit() -> None:
    metadata: dict[str, Any] = {"request_reconstruction": _filled_reconstruction()}
    resolve_request_values(metadata, {"{{window.A}}": [JsArray(tuple(range(70)))]})

    reconstruction = metadata["request_reconstruction"]
    assert len(reconstruction["query"]) == MAX_NAMED_VALUES
    assert reconstruction["query"][0]["name"] == "a[]"
    assert reconstruction["limits"]["query_truncated"] is True

    items = ", ".join(str(index) for index in range(70))
    reconstruction, _contract = _parts(
        'function go(w, r) { axios.get("/api/t", {params: {ids: [' + items + '], t: w, '
        '"l[]": [' + items + ', ...r]}}); }\ngo(window.W, window.R);',
    )
    assert len(reconstruction["query"]) == MAX_NAMED_VALUES
    assert {item["name"] for item in reconstruction["query"]} == {"ids[]"}
    assert reconstruction["limits"]["query_truncated"] is True
    # Members past the cut are not read: no placeholder names an entry the list does not hold.
    assert reconstruction["placeholders"] == []



def test_a_member_that_is_not_reproduced_leaves_no_placeholder_behind() -> None:
    reconstruction, _contract = _parts(
        'function go(w, r) { axios.get("/api/z", {params: {o: {x: w, y: [...r]}, s: "x"}}); }\ngo(window.W, window.R);',
    )

    assert [(name, source) for name, _value, source in _query(reconstruction)] == [("o", "unresolved"), ("s", "literal")]
    # `o[x]` was read before `o[y]` showed the member cannot be written: its token names nothing.
    assert [item["reason"] for item in reconstruction["placeholders"]] == [PARAMS_SERIALIZATION_REASON]
    _structured_placeholder(reconstruction, "o", "{x: w, y: [...r]}")


def test_another_script_s_array_fills_the_axios_param() -> None:
    linked, _events, findings = _Run({
        A: ('window.APP_IDS = [3, 4]; window.APP_O = {a: [1]};', (PAGE,)),
        B: ('axios.get("/api/x", {params: {ids: window.APP_IDS, o: window.APP_O}});', (PAGE,)),
    }).link()

    assert linked == 1
    request = _linked_request(findings)
    reconstruction = _reconstruction(request)
    assert _query(reconstruction) == [
        ("ids[]", "3", "member_path"), ("ids[]", "4", "member_path"), ("o[a][0]", "1", "member_path"),
    ]
    assert reconstruction["placeholders"] == []
    assert AXIOS_PARAMS_ASSUMPTION in reconstruction["analysis_assumptions"]
    targets = sorted(
        (tuple(item["path"]), item["target"]) for item in request.metadata["member_path_resolution"]["references"]
    )
    assert targets == [(("APP_IDS",), "query"), (("APP_O",), "query")]


def test_fetch_sends_no_params() -> None:
    reconstruction, contract = _parts('fetch("/api/f", {params: {a: 1}});')
    assert reconstruction["query"] == []
    assert contract["query_params"] == {}

    reconstruction, contract = _parts('fetch("/api/f2?x=1", {params: {a: 1}, query: {b: 2}});')
    assert _query(reconstruction) == [("x", "1", "literal")]
    assert contract["query_params"] == {"x": "1"}

    # A credential-named param fetch never sends is no query credential.
    _reconstruction_, contract = _parts('fetch("/api/k", {params: {api_key: "k"}});')
    assert contract.get("auth") is None
    _reconstruction_, contract = _parts('axios.get("/api/k", {params: {api_key: "k"}});')
    assert contract["auth"]["in"] == "query"


def _shape(source: str) -> dict[str, Any]:
    results, _ = analyze(source)
    (row,) = [item for item in results if "request_shape" in item.metadata]
    return row.metadata["request_shape"]


def test_a_fetch_request_shape_lists_no_query_names() -> None:
    shape = _shape(
        'import f from "node-fetch"; function g(e){return f("/api/x", {params: {a: 1}, headers: {"X-A": "1"}})}',
    )
    assert "query_params" not in shape and shape["headers"] == ["X-A"]
    shape = _shape('window.fetch = wrap(window.fetch); function g(e){return fetch("/api/x", {params: {a: 1}})}')
    assert "query_params" not in shape
    # Some object's `fetch` member may be a client that takes `params`.
    assert _shape('function g(e){return repo.fetch("/api/x", {params: {a: 1}})}')["query_params"] == ["a"]


def _copy_url(finding: Finding) -> str:
    model = request_model(finding)
    assert model is not None
    return request_url(model, url=model.urls[0].url)


def test_the_copy_url_appends_params_to_the_url_s_own_query() -> None:
    assert _copy_url(_request('axios.get("https://h.example/a?x=1", {params: {x: 2, y: 3}});')) == (
        "https://h.example/a?x=1&x=2&y=3"
    )
    assert _copy_url(_request('axios.get("https://h.example/b", {params: {ids: [1, 2]}});')) == (
        "https://h.example/b?ids%5B%5D=1&ids%5B%5D=2"
    )


def test_the_copy_url_skips_only_the_url_s_own_leading_pairs() -> None:
    def named(*pairs: tuple[str, str]) -> list[NamedValue]:
        return [NamedValue(name, value, "literal") for name, value in pairs]

    # A filled entry whose URL still holds the token is that URL pair.
    assert _with_query("/a?x={{v}}", named(("x", "5"))) == "/a?x={{v}}"
    assert _with_query("/a?x=1&y=2", named(("x", "1"), ("y", "2"), ("x", "3"))) == "/a?x=1&y=2&x=3"
    assert _with_query("/a?x=1&x=2", named(("x", "1"), ("x", "2"))) == "/a?x=1&x=2"
    assert _with_query("/a", named(("x", "1"))) == "/a?x=1"
    assert _with_query("/a?&x=1#f", named(("x", "1"), ("y", "2"))) == "/a?&x=1&y=2#f"
    assert _with_query("/b?z=0", named(("x", "1"))) == "/b?z=0&x=1"
