"""ofetch, Nuxt `$fetch`/`useFetch` and ky calls are requests when the client is established.

An established client is published in Lane A (`api_endpoint`, tag `provenance-assumed`, at most
MEDIUM) with a request contract and a request reconstruction that writes the URL, query, headers
and body the way the client sends them:

- an unbound `$fetch` (the global Nuxt installs) with no in-file evidence against it, under
  `nuxt_global_fetch_is_ofetch`;
- a call of `ofetch`/`$fetch` imported from `ofetch`/`ohmyfetch`, of `useFetch`/`useLazyFetch`
  imported from `#app`/`#imports`/`nuxt/app`, and of the default import of `ky`/`ky-universal`,
  under `imported_module_is_named_library`.

A name alone (`ofetch(...)`, `ky.get(...)`, `useFetch(...)` without an import) stays an unverified
candidate, as does a call that a client would refuse to send. Where library versions write a value
differently, the value is a `params_serialization` (query) or `body_serialization` (body)
placeholder, or the call is no assumed request.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.reporter.poc import NamedValue, _with_query, request_model, request_url
from bundleInspector.rules.request_reconstruction import (
    BODY_SERIALIZATION_REASON,
    PARAMS_SERIALIZATION_REASON,
)
from bundleInspector.storage.models import Confidence, Finding
from tests.fixtures.wpa_lane_support import LANE_A_TYPES, analyze, candidates, lane_a, literals
from tests.test_rules.test_global_request_values import _analyze

EXTERNAL = "external_code_preserves_network_globals"
NUXT_GLOBAL = "nuxt_global_fetch_is_ofetch"
IMPORTED = "imported_module_is_named_library"
JSON_DEFAULTS = [
    ("content-type", "application/json", "default"), ("accept", "application/json", "default"),
]


def _lane_a_rows(results: list[Any]) -> list[Any]:
    """The Lane A results themselves (`lane_a` gives their value and method)."""
    return [item for item in results if item.value_type in LANE_A_TYPES]


def _request(source: str) -> Finding:
    rows = [item for item in _analyze(source) if item.value_type == "api_endpoint"]
    assert len(rows) == 1, [(row.value_type, row.extracted_value) for row in _analyze(source)]
    return rows[0]


def _reconstruction(source: str) -> dict[str, Any]:
    return _request(source).metadata["request_reconstruction"]


def _query(reconstruction: dict[str, Any]) -> list[tuple[str, str]]:
    return [(item["name"], item["value"]) for item in reconstruction["query"]]


def _headers(reconstruction: dict[str, Any]) -> list[tuple[str, str, str]]:
    return [(item["name"], item["value"], item["source"]) for item in reconstruction["headers"]]


def _placeholder_reasons(reconstruction: dict[str, Any]) -> dict[str, str]:
    return {item["token"]: item["reason"] for item in reconstruction["placeholders"]}


def _copy_url(source: str) -> str:
    model = request_model(_request(source))
    assert model is not None
    return request_url(model, url=model.urls[0].url) if model.urls else request_url(model)


def test_the_names_match_the_documentation() -> None:
    assert PARAMS_SERIALIZATION_REASON == "params_serialization"
    assert BODY_SERIALIZATION_REASON == "body_serialization"


# ----------------------------------------------------------------------------------- lanes


@pytest.mark.parametrize(
    ("source", "url", "method"),
    [
        ('$fetch("/api/items", {method: "POST", body: {name: "a"}});', "/api/items", "POST"),
        ('globalThis.$fetch("/api/items");', "/api/items", "GET"),
        ('window.$fetch("/api/items", {method: "delete"});', "/api/items", "DELETE"),
        ('self.$fetch("/api/items", {method: "PATCH", body: {a: 1}});', "/api/items", "PATCH"),
        ('$fetch(`/_i18n/${locale}/messages.json`);', "/_i18n/${...}/messages.json", "GET"),
    ],
)
def test_an_unbound_dollar_fetch_is_an_assumed_request(source: str, url: str, method: str) -> None:
    results, _ = analyze(source)

    (row,) = _lane_a_rows(results)
    assert (row.value_type, row.extracted_value, row.metadata["method"]) == ("api_endpoint", url, method)
    assert "provenance-assumed" in row.tags and row.confidence == Confidence.MEDIUM
    assert row.metadata["provenance_assumptions"] == [NUXT_GLOBAL, EXTERNAL]
    assert row.metadata["request_callee_basis"] == "native_global"
    assert row.metadata["request_client"] == "ofetch"
    assert row.metadata["request_contract"]["method"] == method
    # The request owns its site and its target literal.
    assert candidates(results) == [] and literals(results) == []


@pytest.mark.parametrize(
    ("source", "url", "method", "client"),
    [
        ('import {ofetch} from "ofetch"; ofetch("/api/o", {method: "PUT", body: {a: 1}});', "/api/o", "PUT", "ofetch"),
        ('import {$fetch} from "ohmyfetch"; $fetch("/api/o");', "/api/o", "GET", "ofetch"),
        ('import {ofetch as f} from "ofetch"; f("/api/o", {method: "POST"});', "/api/o", "POST", "ofetch"),
        ('import {useFetch} from "#app"; useFetch("/api/n", {method: "POST", body: {a: 1}});', "/api/n", "POST", "ofetch"),
        ('import {useLazyFetch} from "#imports"; useLazyFetch("/api/n");', "/api/n", "GET", "ofetch"),
        ('import {useFetch as u} from "nuxt/app"; u(() => "/api/n");', "/api/n", "GET", "ofetch"),
        ('import ky from "ky"; ky("api/k");', "api/k", "GET", "ky"),
        ('import ky from "ky"; ky("api/k", {method: "post", json: {a: 1}});', "api/k", "POST", "ky"),
        ('import ky from "ky"; ky.get("api/k");', "api/k", "GET", "ky"),
        ('import k from "ky-universal"; k.post("api/k", {json: {a: 1}});', "api/k", "POST", "ky"),
        ('import ky from "ky"; ky.delete("https://api.example.com/k/1");', "https://api.example.com/k/1", "DELETE", "ky"),
        ('import ky from "ky"; ky.head("api/k");', "api/k", "HEAD", "ky"),
    ],
)
def test_a_call_of_the_imported_library_is_an_assumed_request(
    source: str, url: str, method: str, client: str,
) -> None:
    results, _ = analyze(source)

    (row,) = _lane_a_rows(results)
    assert (row.extracted_value, row.metadata["method"]) == (url, method)
    assert "provenance-assumed" in row.tags and row.confidence == Confidence.MEDIUM
    assert row.metadata["provenance_assumptions"] == [IMPORTED, EXTERNAL]
    assert row.metadata["request_callee_basis"] == "module_import"
    assert row.metadata["request_client"] == client
    assert candidates(results) == [] and literals(results) == []


@pytest.mark.parametrize(
    "source",
    [
        # A name alone is a convention, not an established client.
        'ofetch("/api/o");',
        'ky("api/k");',
        'ky.get("api/k");',
        'ky.post("api/k", {json: {a: 1}});',
        'useFetch("/api/n");',
        'useLazyFetch("/api/n");',
        'import {useFetch} from "@vueuse/core"; useFetch("/api/n");',
        # In-file evidence that the global may be some other function.
        'globalThis.$fetch||(globalThis.$fetch=factory.create({}));$fetch("/api/o");',
        # Instances of a client recognized by name alone (`tests/test_rules/test_client_instances.py`
        # covers instances of an established client).
        'const api = ky.create({prefixUrl: "https://a.example"}); api.get("x");',
        'const api = ofetch.create({baseURL: "https://a.example"}); api("/x");',
    ],
)
def test_a_client_recognized_by_name_alone_stays_a_candidate(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []
    assert candidates(results)


@pytest.mark.parametrize(
    "source",
    [
        'function $fetch(){} $fetch("/fake");',
        'window.$fetch=custom;$fetch("/fake");',
        'const $fetch = make(); $fetch("/fake");',
    ],
)
def test_a_replaced_or_shadowed_dollar_fetch_publishes_no_request(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []


@pytest.mark.parametrize(
    "source",
    [
        # fetch refuses a GET or HEAD request with a body: nothing is sent.
        '$fetch("/api/x", {body: {a: 1}});',
        '$fetch("/api/x", {method: "HEAD", body: "a"});',
        'import ky from "ky"; ky.get("api/x", {json: {a: 1}});',
        'import ky from "ky"; ky("api/x", {body: "a"});',
        # ky's `json: null` is the body `null`.
        'import ky from "ky"; ky.get("api/x", {json: null});',
        # ky 1 throws on a leading slash with `prefixUrl` (ky 2 throws on `prefixUrl` itself).
        'import ky from "ky"; ky.get("/x", {prefixUrl: "https://a.example"});',
        # ky only takes a string, a URL or a Request.
        'import ky from "ky"; ky.get({url: "api/x"});',
        # ky 1 replaces the URL's query with `searchParams`, ky 2 merges them.
        'import ky from "ky"; ky.get("api/x?a=1", {searchParams: {b: 2}});',
        # ufo versions differ on a base followed by another character: `/apix` under `/api`.
        '$fetch("/apix", {baseURL: "/api"});',
        # A `baseUrl` that is not known text resolves the input against an unknown URL.
        'import ky from "ky"; ky.get("users", {baseUrl: window.CFG.api});',
    ],
)
def test_a_call_the_client_does_not_send_as_written_is_no_request(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []
    assert candidates(results)


@pytest.mark.parametrize(
    ("source", "url"),
    [
        # A null or undefined body option is no body: fetch sends the GET request.
        ('$fetch("/api/x", {body: null});', "/api/x"),
        ('$fetch("/api/x", {body: undefined});', "/api/x"),
        ('import ky from "ky"; ky.get("api/x", {body: null});', "api/x"),
        ('import ky from "ky"; ky.get("api/x", {json: undefined});', "api/x"),
    ],
)
def test_a_null_or_undefined_body_option_is_no_body(source: str, url: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == [(url, "GET")]
    assert candidates(results) == []


# ------------------------------------------------------------------------------------ URL


@pytest.mark.parametrize(
    ("source", "url"),
    [
        ('$fetch("/users", {baseURL: "https://api.example.com/v1"});', "https://api.example.com/v1/users"),
        ('$fetch("users", {baseURL: "https://api.example.com/v1/"});', "https://api.example.com/v1/users"),
        ('$fetch("/v1/users", {baseURL: "/v1"});', "/v1/users"),
        ('$fetch("/v1?x=1", {baseURL: "/v1/"});', "/v1?x=1"),
        ('$fetch("/users", {baseURL: "/"});', "/users"),
        ('$fetch("https://other.example/x", {baseURL: "https://api.example.com"});', "https://other.example/x"),
        ('import {useFetch} from "#app"; useFetch("/users", {baseURL: "https://api.example.com"});', "https://api.example.com/users"),
        ('import ky from "ky"; ky.get("users", {prefixUrl: "https://api.example.com/v1"});', "https://api.example.com/v1/users"),
        ('import ky from "ky"; ky.get("users", {prefixUrl: "https://api.example.com/v1/"});', "https://api.example.com/v1/users"),
        ('import ky from "ky"; ky.get("/users", {prefix: "/api/"});', "/api/users"),
        ('import ky from "ky"; ky.get("users", {baseUrl: "https://api.example.com/v1/"});', "https://api.example.com/v1/users"),
        ('import ky from "ky"; ky.get("/users", {baseUrl: "https://api.example.com/v1/"});', "https://api.example.com/users"),
        ('import ky from "ky"; ky.get("users", {baseUrl: "https://api.example.com/v1"});', "https://api.example.com/users"),
        ('import ky from "ky"; ky("users", {prefix: "api", baseUrl: "https://h.example/"});', "https://h.example/api/users"),
    ],
)
def test_the_client_s_base_option_joins_as_the_client_joins_it(source: str, url: str) -> None:
    finding = _request(source)
    reconstruction = finding.metadata["request_reconstruction"]

    assert finding.extracted_value == url
    assert finding.metadata["request_contract"]["url"] == url
    assert reconstruction["url"]["template"] == url


def test_a_dynamic_base_is_a_leading_placeholder_never_dropped() -> None:
    finding = _request('$fetch("/users", {baseURL: window.CFG.api});')
    template = finding.metadata["request_reconstruction"]["url"]["template"]

    assert finding.extracted_value == "${...}/users"
    assert template.startswith("{{") and template.endswith("}}/users")
    finding = _request('import ky from "ky"; ky.get("users", {prefixUrl: window.CFG.api});')
    assert finding.extracted_value == "${...}/users"


# ---------------------------------------------------------------------------------- query


def test_ofetch_merges_params_and_query_in_property_order() -> None:
    finding = _request('$fetch("/api/q", {params: {a: 1, b: "x"}, query: {b: "y", c: true}});')
    reconstruction = finding.metadata["request_reconstruction"]

    assert _query(reconstruction) == [("a", "1"), ("b", "y"), ("c", "true")]
    assert reconstruction["placeholders"] == []
    contract = finding.metadata["request_contract"]["query_params"]
    assert set(contract) == {"a", "b", "c"} and contract["b"] == "y"


def test_ofetch_writes_arrays_as_repeated_pairs_and_objects_as_json() -> None:
    reconstruction = _reconstruction(
        '$fetch("/api/q", {query: {ids: [1, "two", false], f: {x: 1, y: "z"}, s: "a b"}});',
    )

    assert _query(reconstruction) == [
        ("ids", "1"), ("ids", "two"), ("ids", "false"), ("f", '{"x":1,"y":"z"}'), ("s", "a b"),
    ]


def test_ofetch_leaves_out_undefined_and_marks_the_values_its_versions_write_differently() -> None:
    reconstruction = _reconstruction(
        '$fetch("/api/q", {query: {u: undefined, n: null, e: "", m: [1, null], o: [{a: 1}], k: "v"}});',
    )
    entries = _query(reconstruction)
    reasons = _placeholder_reasons(reconstruction)

    assert [name for name, _value in entries] == ["n", "e", "m", "o", "k"]
    for name, value in entries[:4]:
        assert reasons[value] == PARAMS_SERIALIZATION_REASON, name
    assert entries[4] == ("k", "v")


def test_an_ofetch_value_replaces_the_url_s_own_pair_in_place() -> None:
    source = '$fetch("https://h.example/a?x=1&y=2", {query: {x: 3, z: 4}});'
    reconstruction = _reconstruction(source)

    assert reconstruction["query_merge"] == "set"
    assert _query(reconstruction) == [("x", "3"), ("y", "2"), ("z", "4")]
    assert [item.get("replaces", False) for item in reconstruction["query"]] == [True, False, False]
    assert _copy_url(source) == "https://h.example/a?x=3&y=2&z=4"


def test_an_ofetch_undefined_value_removes_the_url_s_own_pair() -> None:
    source = '$fetch("https://h.example/a?x=1&y=2&x=5", {query: {x: undefined}});'

    assert _query(_reconstruction(source)) == [("y", "2")]
    assert _copy_url(source) == "https://h.example/a?y=2"
    assert set(_request(source).metadata["request_contract"]["query_params"]) == {"y"}


def test_an_ofetch_value_replaces_every_url_pair_of_its_name() -> None:
    source = '$fetch("https://h.example/a?x=1&x=2&y=3", {query: {x: "n"}});'

    assert _query(_reconstruction(source)) == [("x", "n"), ("y", "3")]
    assert _copy_url(source) == "https://h.example/a?x=n&y=3"


def test_an_ofetch_array_for_a_name_the_url_has_is_one_placeholder() -> None:
    source = '$fetch("https://h.example/a?x=1", {query: {x: [5, 6]}});'
    reconstruction = _reconstruction(source)
    ((name, value),) = _query(reconstruction)

    assert name == "x" and _placeholder_reasons(reconstruction)[value] == PARAMS_SERIALIZATION_REASON
    assert _copy_url(source) == f"https://h.example/a?x={value}"


def test_ky_writes_search_params_as_url_search_params_does() -> None:
    finding = _request(
        'import ky from "ky"; ky.get("https://h.example/s", {searchParams: {a: 1, b: "x", n: null, t: false}});',
    )
    reconstruction = finding.metadata["request_reconstruction"]

    assert _query(reconstruction) == [("a", "1"), ("b", "x"), ("n", "null"), ("t", "false")]
    assert "query_merge" not in reconstruction
    assert set(finding.metadata["request_contract"]["query_params"]) == {"a", "b", "n", "t"}
    assert _copy_url(
        'import ky from "ky"; ky.get("https://h.example/s", {searchParams: {a: 1, b: "x"}});',
    ) == "https://h.example/s?a=1&b=x"


@pytest.mark.parametrize(
    ("options", "pairs"),
    [
        ('{searchParams: "?a=1&b=2"}', [("a", "1"), ("b", "2")]),
        ('{searchParams: "a=1&a=2"}', [("a", "1"), ("a", "2")]),
        ('{searchParams: [["a", "1"], ["a", 2]]}', [("a", "1"), ("a", "2")]),
    ],
)
def test_ky_takes_a_query_string_or_a_list_of_pairs(options: str, pairs: list[tuple[str, str]]) -> None:
    reconstruction = _reconstruction(f'import ky from "ky"; ky.get("https://h.example/s", {options});')

    assert _query(reconstruction) == pairs
    assert reconstruction["limits"]["query_truncated"] is False


def test_a_ky_pair_that_is_not_a_name_and_a_value_is_not_written() -> None:
    # `URLSearchParams` takes only two-item pairs: the others are not written, and the list is
    # marked incomplete rather than guessed.
    reconstruction = _reconstruction(
        'import ky from "ky"; ky.get("https://h.example/s", {searchParams: [["a", "1", "x"], ["b", "2"]]});',
    )

    assert _query(reconstruction) == [("b", "2")]
    assert reconstruction["limits"]["query_truncated"] is True


def test_ky_values_outside_its_documented_types_are_placeholders() -> None:
    reconstruction = _reconstruction(
        'import ky from "ky"; ky.get("api/s", {searchParams: {u: undefined, arr: [1, 2], o: {k: 1}, s: "v"}});',
    )
    entries = _query(reconstruction)
    reasons = _placeholder_reasons(reconstruction)

    assert [name for name, _value in entries] == ["u", "arr", "o", "s"]
    for name, value in entries[:3]:
        assert reasons[value] == PARAMS_SERIALIZATION_REASON, name
    assert entries[3] == ("s", "v")


def test_ky_and_ofetch_ignore_the_axios_params_option() -> None:
    assert _query(_reconstruction('import ky from "ky"; ky.get("api/s", {params: {a: 1}});')) == []
    assert _request('import ky from "ky"; ky.get("api/s", {params: {a: 1}});').metadata[
        "request_contract"
    ]["query_params"] == {}


# -------------------------------------------------------------------------- body, headers


def test_ofetch_sends_an_object_body_as_json_with_its_default_headers() -> None:
    finding = _request('$fetch("/api/b", {method: "post", body: {name: "a", n: 1}});')
    reconstruction = finding.metadata["request_reconstruction"]
    contract = finding.metadata["request_contract"]

    assert reconstruction["method"]["value"] == "POST"
    assert (reconstruction["body"]["kind"], reconstruction["body"]["text"]) == ("json", '{"name":"a","n":1}')
    assert _headers(reconstruction) == JSON_DEFAULTS
    assert contract["content_type"] == "application/json"
    assert {name.lower(): value for name, value in contract["headers"].items()} == {
        "content-type": "application/json", "accept": "application/json",
    }
    assert contract["body"]["kind"] == "json"


def test_an_ofetch_header_the_call_sets_wins_over_the_default() -> None:
    reconstruction = _reconstruction(
        '$fetch("/api/b", {method: "PUT", headers: {"Content-Type": "text/plain"}, body: "raw"});',
    )

    assert _headers(reconstruction) == [
        ("Content-Type", "text/plain", "literal"), ("accept", "application/json", "default"),
    ]
    assert (reconstruction["body"]["kind"], reconstruction["body"]["text"]) == ("text", "raw")


def test_ofetch_sends_a_string_body_as_is_with_the_json_defaults() -> None:
    finding = _request('$fetch("/api/b", {method: "POST", body: "a=1&b=2"});')
    reconstruction = finding.metadata["request_reconstruction"]

    assert reconstruction["body"]["text"] == "a=1&b=2"
    assert _headers(reconstruction) == JSON_DEFAULTS
    model = request_model(finding)
    assert model is not None and model.generated_headers == ()


def test_ofetch_passes_form_data_through_without_default_headers() -> None:
    reconstruction = _reconstruction(
        'const fd = new FormData(); fd.append("f", "v"); $fetch("/api/u", {method: "POST", body: fd});',
    )

    assert _headers(reconstruction) == []
    assert reconstruction["body"]["kind"] == "form"


def test_ofetch_adds_no_json_headers_for_a_falsy_body() -> None:
    # ofetch serializes only a truthy body; fetch sends the empty string as it is.
    reconstruction = _reconstruction('$fetch("/api/b", {method: "POST", body: ""});')

    assert _headers(reconstruction) == []
    assert reconstruction["body"]["text"] == ""


@pytest.mark.parametrize(
    ("source", "headers"),
    [
        # Newer ofetch converts an object to URLSearchParams under this content type; 1.x sends JSON.
        (
            '$fetch("/api/b", {method: "POST", headers: {"content-type": "application/x-www-form-urlencoded"}, body: {a: 1}});',
            [("content-type", "application/x-www-form-urlencoded", "literal"), ("accept", "application/json", "default")],
        ),
        # ofetch stringifies only for PATCH, POST, PUT and DELETE; fetch writes other objects as text.
        ('$fetch("/api/b", {method: "OPTIONS", body: {a: 1}});', []),
    ],
)
def test_an_ofetch_body_its_versions_or_fetch_write_differently_is_a_placeholder(
    source: str, headers: list[tuple[str, str, str]],
) -> None:
    finding = _request(source)
    reconstruction = finding.metadata["request_reconstruction"]
    body = reconstruction["body"]

    assert body["kind"] == "unknown"
    assert _placeholder_reasons(reconstruction)[body["text"]] == BODY_SERIALIZATION_REASON
    assert finding.metadata["request_contract"]["body"]["kind"] == "unknown"
    assert _headers(reconstruction) == headers


def test_ky_sends_json_as_json_stringify_with_a_default_content_type() -> None:
    finding = _request('import ky from "ky"; ky.post("api/j", {json: {a: 1, b: [true]}});')
    reconstruction = finding.metadata["request_reconstruction"]

    assert (reconstruction["body"]["kind"], reconstruction["body"]["text"]) == ("json", '{"a":1,"b":[true]}')
    assert _headers(reconstruction) == [("content-type", "application/json", "default")]
    assert finding.metadata["request_contract"]["content_type"] == "application/json"
    # The verb is the shortcut's own.
    assert reconstruction["method"] == {"value": "POST", "source": "literal"}


def test_ky_json_of_a_string_is_a_quoted_json_string() -> None:
    reconstruction = _reconstruction('import ky from "ky"; ky.post("api/j", {json: "s\\"q"});')

    assert (reconstruction["body"]["kind"], reconstruction["body"]["text"]) == ("json", '"s\\"q"')


def test_ky_json_wins_over_body_and_a_set_content_type_wins_over_the_default() -> None:
    reconstruction = _reconstruction('import ky from "ky"; ky.post("api/j", {body: "raw", json: {a: 1}});')
    assert reconstruction["body"]["text"] == '{"a":1}'

    reconstruction = _reconstruction(
        'import ky from "ky"; ky.put("api/j", {headers: {"content-type": "text/plain"}, json: {a: 1}});',
    )
    assert _headers(reconstruction) == [("content-type", "text/plain", "literal")]


def test_ky_passes_a_body_through_without_a_default_header() -> None:
    reconstruction = _reconstruction('import ky from "ky"; ky.post("api/j", {body: "x=1"});')

    assert (reconstruction["body"]["kind"], reconstruction["body"]["text"]) == ("urlencoded", "x=1")
    assert _headers(reconstruction) == []


def test_nuxt_use_fetch_takes_the_url_a_function_returns_and_the_ofetch_options() -> None:
    finding = _request(
        'import {useFetch} from "#app"; useFetch(() => "/api/f", {method: "POST", query: {q: 1}, body: {a: 1}});',
    )
    reconstruction = finding.metadata["request_reconstruction"]

    assert finding.extracted_value == "/api/f"
    assert reconstruction["url"]["template"] == "/api/f"
    assert _query(reconstruction) == [("q", "1")]
    assert reconstruction["body"]["text"] == '{"a":1}'
    assert _headers(reconstruction) == JSON_DEFAULTS


# ------------------------------------------------------------------------------------ PoC


def _named(*pairs: tuple[str, str], replaced: tuple[int, ...] = ()) -> list[NamedValue]:
    return [
        NamedValue(name, value, "literal", replaces=index in replaced)
        for index, (name, value) in enumerate(pairs)
    ]


def test_the_set_merge_writes_each_url_pair_in_its_place() -> None:
    assert _with_query("/a?x=1&y=2", _named(("x", "3"), ("y", "2"), ("z", "4"), replaced=(0,)), merge="set") == (
        "/a?x=3&y=2&z=4"
    )
    # A pair no entry stands for is removed; one kept unchanged keeps its own spelling.
    assert _with_query("/a?x=1&y=a%20b&x=2#f", _named(("y", "a b")), merge="set") == "/a?y=a%20b#f"
    assert _with_query("/a", _named(("x", "1")), merge="set") == "/a?x=1"
    assert _with_query("/a?x={{v}}", _named(("x", "5")), merge="set") == "/a?x={{v}}"
    # The default merge appends, as axios does.
    assert _with_query("/a?x=1", _named(("x", "3"), replaced=(0,))) == "/a?x=1"


def test_the_set_merge_never_removes_a_pair_from_a_cut_list() -> None:
    assert _with_query("/a?x=1&y=2", _named(("x", "3"), replaced=(0,)), merge="set", complete=False) == (
        "/a?x=3&y=2"
    )


def test_the_set_merge_writes_the_names_in_javascript_object_order() -> None:
    # ufo `withQuery` writes `{...parseQuery(search), ...query}`: array-index names first, ascending,
    # then the other names in the order they first appear, every pair of one name together.
    assert _with_query("/a?b=1&0=z", _named(("0", "z"), ("b", "1")), merge="set") == "/a?0=z&b=1"
    assert _with_query("/a?a=1&b=2&a=3", _named(("a", "1"), ("a", "3"), ("b", "2")), merge="set") == (
        "/a?a=1&a=3&b=2"
    )
    assert _with_query("/a?b=1", _named(("b", "1"), ("10", "x"), ("2", "y")), merge="set") == "/a?2=y&10=x&b=1"
    # A cut list keeps the pairs no entry stands for, in the same order.
    assert _with_query("/a?y=2&1=q", _named(("x", "3")), merge="set", complete=False) == "/a?1=q&y=2&x=3"
    # A leading zero, a sign or another script's digit makes an ordinary name.
    assert _with_query("/a?b=1&01=z&-1=m", _named(("b", "1"), ("01", "z"), ("-1", "m")), merge="set") == (
        "/a?b=1&01=z&-1=m"
    )
    assert _with_query("/a?b=1", _named(("b", "1"), ("\u0661", "n")), merge="set") == "/a?b=1&%D9%A1=n"


def test_the_copied_ofetch_url_writes_the_query_in_object_order() -> None:
    assert _copy_url('$fetch("https://h.example/a?b=1", {query: {0: "z"}});') == "https://h.example/a?0=z&b=1"


def test_the_request_fragment_and_its_texts_carry_the_set_merge() -> None:
    from bundleInspector.reporter.poc import request_fragment

    finding = _request('$fetch("https://h.example/a?x=1", {method: "POST", query: {x: 2}, body: {a: 1}});')
    fragment = request_fragment(finding)

    assert fragment is not None
    assert fragment["urls"][0]["request_url"] == "https://h.example/a?x=2"
    assert fragment["query"][0] == {"name": "x", "value": "2", "source": "literal", "replaces": True}
    assert "https://h.example/a?x=2" in fragment["urls"][0]["formats"]["curl"]
