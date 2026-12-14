"""ky and ofetch instances created in the file are requests with their defaults merged.

A call of an instance that the file creates from an established client (`ky.create`, `ky.extend`,
`$fetch.create`, `ofetch.create`, and chains of them) is an assumed Lane A request under the
client's own identity assumption. The instance defaults are merged the way each library merges
them: ky deep-merges (headers merged, `undefined` deletes a header, other options last wins,
`create` on an instance starts over), ofetch merges defaults one level deep (a later layer's option
replaces the earlier one) and, per request, `{...defaults, ...options}` with headers merged and the
query written as `{...params, ...query}` of the defaults, then of the call.

A merge that the library's versions perform differently, defaults that are not a static object,
defaults that set a body and any receiver other than an in-file binding nothing rewrites stay
unverified candidates. Nuxt joins a relative `$fetch` target with the app base URL, which this
analysis cannot see: such rows state `nuxt_app_base_url_is_root`.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.reporter.poc import request_model, request_url
from bundleInspector.storage.models import Confidence, Finding
from tests.fixtures.wpa_lane_support import LANE_A_TYPES, analyze, candidates, lane_a
from tests.test_rules.test_global_request_values import _analyze

EXTERNAL = "external_code_preserves_network_globals"
NUXT_GLOBAL = "nuxt_global_fetch_is_ofetch"
IMPORTED = "imported_module_is_named_library"
NUXT_BASE = "nuxt_app_base_url_is_root"
KY = 'import ky from "ky"; '
OFETCH = 'import {ofetch} from "ofetch"; '


def _rows(results: list[Any]) -> list[Any]:
    return [item for item in results if item.value_type in LANE_A_TYPES]


def _request(source: str) -> Finding:
    rows = [item for item in _analyze(source) if item.value_type == "api_endpoint"]
    assert len(rows) == 1, [(row.value_type, row.extracted_value) for row in _analyze(source)]
    return rows[0]


def _reconstruction(source: str) -> dict[str, Any]:
    return _request(source).metadata["request_reconstruction"]


def _headers(reconstruction: dict[str, Any]) -> list[tuple[str, str, str]]:
    return [(item["name"], item["value"], item["source"]) for item in reconstruction["headers"]]


def _query(reconstruction: dict[str, Any]) -> list[tuple[str, str]]:
    return [(item["name"], item["value"]) for item in reconstruction["query"]]


def _url(reconstruction: dict[str, Any]) -> str:
    return str(reconstruction["url"]["template"])


def _copy_url(source: str) -> str:
    model = request_model(_request(source))
    assert model is not None
    return request_url(model, url=model.urls[0].url) if model.urls else request_url(model)


# ------------------------------------------------------------------------------- ky instances


@pytest.mark.parametrize(
    ("source", "url", "method"),
    [
        (KY + 'const api = ky.create({prefixUrl: "https://a.example/v1"}); api.get("users");',
         "https://a.example/v1/users", "GET"),
        (KY + 'const api = ky.extend({prefixUrl: "https://a.example/v1"}); api.post("users", {json: {a: 1}});',
         "https://a.example/v1/users", "POST"),
        (KY + 'const api = ky.create({prefixUrl: "https://a.example"}); api("items", {method: "put", json: {a: 1}});',
         "https://a.example/items", "PUT"),
        (KY + 'const api = ky.create({prefix: "/api"}); api.delete("/items/1");', "/api/items/1", "DELETE"),
        (KY + 'const api = ky.create({baseUrl: "https://a.example/api/"}); api.get("items");',
         "https://a.example/api/items", "GET"),
        # A chained `extend` inherits and overrides; `create` on an instance starts over.
        (KY + 'const api = ky.create({prefixUrl: "https://a.example"});'
              ' const v2 = api.extend({prefixUrl: "https://b.example"}); v2.get("x");',
         "https://b.example/x", "GET"),
        (KY + 'const api = ky.create({prefixUrl: "https://a.example", method: "post"});'
              ' const fresh = api.create({prefixUrl: "https://c.example"}); fresh("y");',
         "https://c.example/y", "GET"),
        # A default method applies to a call without one; a verb shortcut always wins.
        (KY + 'const api = ky.create({prefixUrl: "https://a.example", method: "post"}); api("x");',
         "https://a.example/x", "POST"),
        (KY + 'const api = ky.create({prefixUrl: "https://a.example", method: "post"}); api.get("x");',
         "https://a.example/x", "GET"),
        # The call's own base option wins over the instance's.
        (KY + 'const api = ky.create({prefixUrl: "https://a.example"}); api.get("x", {prefixUrl: "https://d.example"});',
         "https://d.example/x", "GET"),
    ],
)
def test_a_ky_instance_call_is_an_assumed_request(source: str, url: str, method: str) -> None:
    results, _ = analyze(source)

    (row,) = _rows(results)
    assert (row.value_type, row.extracted_value, row.metadata["method"]) == ("api_endpoint", url, method)
    assert "provenance-assumed" in row.tags and row.confidence == Confidence.MEDIUM
    assert row.metadata["provenance_assumptions"] == [IMPORTED, EXTERNAL]
    assert row.metadata["request_callee_basis"] == "module_import"
    assert row.metadata["request_client"] == "ky"
    assert row.metadata["request_contract"]["method"] == method
    assert candidates(results) == []
    reconstruction = row.metadata["request_reconstruction"]
    assert _url(reconstruction) == url


def test_ky_instance_headers_are_merged_and_undefined_deletes_one() -> None:
    source = KY + (
        'const api = ky.create({prefixUrl: "https://a.example", headers: {"X-App": "web", "X-Drop": "1"}});'
        ' const b = api.extend({headers: {"X-Drop": undefined, "X-Ver": "2"}});'
        ' b.get("x", {headers: {"X-Call": "c"}});'
    )
    row = _request(source)

    assert _headers(row.metadata["request_reconstruction"]) == [
        ("X-App", "web", "default"), ("X-Ver", "2", "default"), ("X-Call", "c", "literal"),
    ]
    assert row.metadata["request_contract"]["headers"] == {"X-App": "web", "X-Ver": "2", "X-Call": "c"}


def test_a_ky_call_header_of_undefined_is_not_sent() -> None:
    row = _request(KY + 'ky.get("https://a.example/x", {headers: {a: "1", b: undefined}});')

    assert _headers(row.metadata["request_reconstruction"]) == [("a", "1", "literal")]
    assert row.metadata["request_contract"]["headers"] == {"a": "1"}


def test_a_ky_instance_call_removes_an_instance_header_with_undefined() -> None:
    row = _request(KY + (
        'const api = ky.create({prefixUrl: "https://a.example", headers: {a: "1", b: "2"}});'
        ' api.get("x", {headers: {a: undefined}});'
    ))

    assert _headers(row.metadata["request_reconstruction"]) == [("b", "2", "default")]
    assert row.metadata["request_contract"]["headers"] == {"b": "2"}


def test_ky_instance_json_default_content_type_respects_an_instance_header() -> None:
    row = _request(KY + (
        'const api = ky.create({prefixUrl: "https://a.example", headers: {"Content-Type": "application/vnd.x+json"}});'
        ' api.post("x", {json: {a: 1}});'
    ))

    assert _headers(row.metadata["request_reconstruction"]) == [
        ("Content-Type", "application/vnd.x+json", "default"),
    ]
    assert row.metadata["request_reconstruction"]["body"]["text"] == '{"a":1}'


def test_ky_instance_search_params_of_two_layers_are_written_in_layer_order() -> None:
    source = KY + (
        'const api = ky.create({prefixUrl: "https://a.example", searchParams: {lang: "en"}});'
        ' api.get("x", {searchParams: {page: 2}});'
    )
    row = _request(source)

    assert _query(row.metadata["request_reconstruction"]) == [("lang", "en"), ("page", "2")]
    assert [item["source"] for item in row.metadata["request_reconstruction"]["query"]] == ["default", "literal"]
    assert set(row.metadata["request_contract"]["query_params"]) == {"lang", "page"}
    assert _copy_url(source) == "https://a.example/x?lang=en&page=2"


def test_ky_instance_fetch_options_come_from_the_defaults() -> None:
    reconstruction = _reconstruction(KY + (
        'const api = ky.create({prefixUrl: "https://a.example", credentials: "include", mode: "cors"});'
        ' api.get("x", {mode: "same-origin"});'
    ))

    assert reconstruction["options"]["credentials"] == "include"
    assert reconstruction["options"]["mode"] == "same-origin"


@pytest.mark.parametrize(
    "source",
    [
        # Defaults the analysis cannot read completely.
        KY + 'const api = ky.create({...base, prefixUrl: "https://a.example"}); api.get("x");',
        KY + 'const api = ky.create(settings); api.get("https://a.example/x");',
        KY + 'const api = ky.extend(o => ({prefixUrl: o.prefixUrl + "/v2"})); api.get("x");',
        KY + 'const api = ky.create({[key]: "https://a.example"}); api.get("https://a.example/x");',
        # Defaults that set a body.
        KY + 'const api = ky.create({prefixUrl: "https://a.example", json: {a: 1}}); api.post("x");',
        # ky 1 replaces a search parameter that two layers set, ky 2 accumulates both.
        KY + 'const api = ky.create({prefixUrl: "https://a.example", searchParams: {page: 1}});'
             ' api.get("x", {searchParams: {page: 2}});',
        KY + 'const api = ky.create({prefixUrl: "https://a.example", searchParams: "a=1"});'
             ' api.get("x", {searchParams: {b: 2}});',
        # ky 1 writes array-index names first, ky 2 in layer order.
        KY + 'const api = ky.create({prefixUrl: "https://a.example", searchParams: {b: "1"}});'
             ' api.get("x", {searchParams: {0: "z"}});',
        KY + 'const api = ky.create({prefixUrl: "https://a.example", searchParams: {b: "1"}});'
             ' api.get("x", {searchParams: {"0": "z"}});',
        # An option spelled `undefined` or `null` over an earlier layer's (ky drops merged headers so).
        KY + 'const api = ky.create({prefixUrl: "https://a.example", headers: {a: "1"}});'
             ' const v2 = api.extend({headers: undefined}); v2.get("x");',
        KY + 'const api = ky.create({prefixUrl: "https://a.example"}); api.get("https://b.example/x", {prefixUrl: null});',
        # The library recognized by name only.
        'const api = ky.create({prefixUrl: "https://a.example"}); api.get("x");',
    ],
)
def test_a_ky_instance_the_analysis_cannot_model_stays_a_candidate(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []
    rows = candidates(results)
    assert rows and {family for _, _, family in rows} == {"ky"}


@pytest.mark.parametrize(
    "source",
    [
        '$fetch("/x", {...opts});',
        KY + 'ky("https://a.example/x", {...opts});',
        # Over the instance's default method too.
        KY + 'const api = ky.create({prefixUrl: "https://a.example", method: "post"}); api("x", {...opts});',
        'const api = $fetch.create({baseURL: "/api", method: "POST"}); api("/x", {...opts});',
    ],
)
def test_options_that_may_set_the_method_leave_it_unknown(source: str) -> None:
    results, _ = analyze(source)

    assert [method for _, method in lane_a(results)] == ["UNKNOWN"]


@pytest.mark.parametrize(("hops", "assumed"), [(8, True), (9, False)])
def test_an_instance_chain_is_followed_up_to_its_bound(hops: int, assumed: bool) -> None:
    steps = ['const a1 = ky.create({prefixUrl: "https://a.example"});']
    steps += [f"const a{index} = a{index - 1}.extend({{}});" for index in range(2, hops + 1)]
    results, _ = analyze(KY + " ".join(steps) + f' a{hops}.get("x");')

    assert lane_a(results) == ([("https://a.example/x", "GET")] if assumed else [])


def test_instance_headers_the_analysis_cannot_read_leave_the_headers_incomplete() -> None:
    reconstruction = _reconstruction(KY + (
        'const api = ky.create({prefixUrl: "https://a.example", headers: readHeaders()}); api.get("x");'
    ))

    assert reconstruction["headers"] == []
    assert reconstruction["confidence"]["headers"] == "low"


@pytest.mark.parametrize(
    "source",
    [
        # A receiver that the file rewrites, or one that is no in-file binding.
        KY + 'let api = ky.create({prefixUrl: "https://a.example"}); api = other; api.get("x");',
        KY + 'this.api = ky.create({prefixUrl: "https://a.example"}); this.api.get("x");',
        KY + 'const o = {api: ky.create({prefixUrl: "https://a.example"})}; o.api.get("x");',
        # A write of the factory member, also behind a missing-value guard.
        KY + 'ky.create || (ky.create = custom); const api = ky.create({prefixUrl: "https://a.example"}); api.get("x");',
        # A call of an instance name that the file also writes elsewhere.
        KY + 'let api = ky.create({prefixUrl: "https://a.example"}); function reset() { api = other; } api("x");',
        'let api = $fetch.create({baseURL: "https://a.example"}); [api] = [other]; api("/z");',
        # A computed write through the global object may replace a script's top-level binding.
        'var api = $fetch.create({baseURL: "https://a.example"}); window[k] = other; api("/z");',
        # An in-file write of the factory member or of the global the instance is created from.
        KY + 'ky.create = custom; const api = ky.create({prefixUrl: "https://a.example"}); api.get("x");',
        'window.$fetch = custom; const api = $fetch.create({baseURL: "https://a.example"}); api("/z");',
        'var api = $fetch.create({baseURL: "https://a.example"}); api = other; api("/z");',
    ],
)
def test_an_instance_of_a_rewritten_binding_is_no_assumed_request(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []


def test_a_ky_instance_candidate_reads_options_not_a_body() -> None:
    results, _ = analyze(
        'const api = ky.create({prefixUrl: "https://a.example"}); api.post("x", {json: {a: 1}, headers: {h: "1"}});',
    )

    (row,) = [item for item in results if item.value_type == "request_site_candidate"]
    assert row.metadata["request_family"] == "ky"
    shape = row.metadata["request_shape"]
    assert shape["method"] == "POST"
    # The options object is ky's (`json`, `headers`), not an axios-style body.
    assert shape["body"] == {"kind": "json", "keys": ["a"]}
    assert shape["headers"] == ["h"]


# ---------------------------------------------------------------------------- ofetch instances


@pytest.mark.parametrize(
    ("source", "url", "method", "identity", "basis"),
    [
        ('const api = $fetch.create({baseURL: "/api"}); api("/users");', "/api/users", "GET", NUXT_GLOBAL,
         "native_global"),
        ('const api = globalThis.$fetch.create({baseURL: "/api"}); api("/users", {method: "DELETE"});',
         "/api/users", "DELETE", NUXT_GLOBAL, "native_global"),
        (OFETCH + 'const api = ofetch.create({baseURL: "https://a.example/v1"}); api("/u", {method: "POST", body: {a: 1}});',
         "https://a.example/v1/u", "POST", IMPORTED, "module_import"),
        ('import {$fetch} from "ofetch"; const api = $fetch.create({baseURL: "https://a.example"}); api("/u");',
         "https://a.example/u", "GET", IMPORTED, "module_import"),
        # A chained `create` keeps an option the later layer does not set.
        (OFETCH + 'const a = ofetch.create({baseURL: "https://a.example"}); const b = a.create({method: "PUT"}); b("/z");',
         "https://a.example/z", "PUT", IMPORTED, "module_import"),
        (OFETCH + 'const a = ofetch.create({baseURL: "https://a.example"}); const b = a.create({baseURL: "https://b.example"}); b("/z");',
         "https://b.example/z", "GET", IMPORTED, "module_import"),
        # The call's own options win over the defaults.
        (OFETCH + 'const api = ofetch.create({baseURL: "https://a.example", method: "POST"}); api("/z", {method: "PATCH", baseURL: "https://c.example"});',
         "https://c.example/z", "PATCH", IMPORTED, "module_import"),
    ],
)
def test_an_ofetch_instance_call_is_an_assumed_request(
    source: str, url: str, method: str, identity: str, basis: str,
) -> None:
    results, _ = analyze(source)

    (row,) = _rows(results)
    assert (row.value_type, row.extracted_value, row.metadata["method"]) == ("api_endpoint", url, method)
    assert row.metadata["provenance_assumptions"] == [identity, EXTERNAL]
    assert row.metadata["request_callee_basis"] == basis
    assert row.metadata["request_client"] == "ofetch"
    assert NUXT_BASE not in (row.metadata.get("projection_assumptions") or [])
    assert candidates(results) == []
    assert _url(row.metadata["request_reconstruction"]) == url


def test_ofetch_instance_headers_merge_per_request_and_replace_per_layer() -> None:
    per_request = _request(OFETCH + (
        'const api = ofetch.create({baseURL: "https://a.example", headers: {"X-App": "web"}});'
        ' api("/z", {headers: {"X-Call": "c"}});'
    ))
    per_layer = _request(OFETCH + (
        'const a = ofetch.create({baseURL: "https://a.example", headers: {x: "1"}});'
        ' const b = a.create({headers: {y: "2"}}); b("/z");'
    ))

    assert _headers(per_request.metadata["request_reconstruction"]) == [
        ("X-App", "web", "default"), ("X-Call", "c", "literal"),
    ]
    assert per_request.metadata["request_contract"]["headers"] == {"X-App": "web", "X-Call": "c"}
    assert _headers(per_layer.metadata["request_reconstruction"]) == [("y", "2", "default")]


def test_ofetch_instance_json_defaults_follow_the_instance_method_and_headers() -> None:
    posted = _request(OFETCH + (
        'const api = ofetch.create({baseURL: "https://a.example", method: "POST"}); api("/z", {body: {a: 1}});'
    ))
    typed = _request(OFETCH + (
        'const api = ofetch.create({baseURL: "https://a.example", headers: {"content-type": "text/plain"}});'
        ' api("/z", {method: "POST", body: {a: 1}});'
    ))

    assert _headers(posted.metadata["request_reconstruction"]) == [
        ("content-type", "application/json", "default"), ("accept", "application/json", "default"),
    ]
    assert posted.metadata["request_contract"]["body"]["kind"] == "json"
    assert _headers(typed.metadata["request_reconstruction"]) == [
        ("content-type", "text/plain", "default"), ("accept", "application/json", "default"),
    ]


def test_an_ofetch_instance_urlencoded_content_type_leaves_an_object_body_unserialized() -> None:
    # ofetch's versions write an object body under an urlencoded content type differently,
    # whether the call or the instance defaults set it.
    row = _request(OFETCH + (
        'const api = ofetch.create({baseURL: "https://a.example",'
        ' headers: {"content-type": "application/x-www-form-urlencoded"}});'
        ' api("/z", {method: "POST", body: {a: 1}});'
    ))
    reconstruction = row.metadata["request_reconstruction"]

    assert row.metadata["request_contract"]["body"]["kind"] == "unknown"
    assert reconstruction["body"]["kind"] == "unknown"
    assert [item["reason"] for item in reconstruction["placeholders"]] == ["body_serialization"]
    # ofetch adds `accept` for any JSON-serializable body, as for the call's own content type.
    assert _headers(reconstruction) == [
        ("content-type", "application/x-www-form-urlencoded", "default"), ("accept", "application/json", "default"),
    ]


def test_ofetch_instance_headers_are_those_of_the_last_layer_that_sets_them() -> None:
    reconstruction = _reconstruction(OFETCH + (
        'const a = ofetch.create({baseURL: "https://a.example", headers: readHeaders()});'
        ' const b = a.create({headers: {}}); b("/z");'
    ))

    # The later layer's empty headers replace the earlier ones that the analysis cannot read.
    assert reconstruction["headers"] == []
    assert reconstruction["confidence"]["headers"] == "medium"


def test_ofetch_instance_query_is_the_defaults_then_the_call_set_in_place() -> None:
    source = OFETCH + (
        'const api = ofetch.create({baseURL: "https://a.example", query: {lang: "en", page: 1}});'
        ' api("/z?keep=1", {query: {page: 2}});'
    )
    row = _request(source)

    assert _query(row.metadata["request_reconstruction"]) == [("keep", "1"), ("lang", "en"), ("page", "2")]
    assert [item["source"] for item in row.metadata["request_reconstruction"]["query"]] == [
        "literal", "default", "literal",
    ]
    # The contract records a number literal by its type, as for any client.
    assert row.metadata["request_contract"]["query_params"] == {"keep": "1", "lang": "en", "page": "number"}
    assert _copy_url(source) == "https://a.example/z?keep=1&lang=en&page=2"


def test_an_ofetch_call_query_member_of_undefined_removes_an_instance_default() -> None:
    row = _request(OFETCH + (
        'const api = ofetch.create({baseURL: "https://a.example", query: {lang: "en", v: "1"}});'
        ' api("/z", {query: {lang: undefined}});'
    ))

    assert _query(row.metadata["request_reconstruction"]) == [("v", "1")]
    assert row.metadata["request_contract"]["query_params"] == {"v": "1"}


@pytest.mark.parametrize(
    "source",
    [
        # Global options as a second argument (a custom fetch, more defaults).
        OFETCH + 'const api = ofetch.create({baseURL: "https://a.example"}, {fetch: custom}); api("/z");',
        # Defaults that set a body.
        OFETCH + 'const api = ofetch.create({baseURL: "https://a.example", body: {a: 1}}); api("/z", {method: "POST"});',
        # ofetch 1.3 writes `{...params, ...query}` per layer pair, 1.4 the defaults first.
        OFETCH + 'const api = ofetch.create({baseURL: "https://a.example", query: {a: 1}}); api("/z", {params: {b: 2}});',
        # ofetch 1.3 drops a default the call sets to undefined, 1.4 keeps it.
        OFETCH + 'const api = ofetch.create({baseURL: "https://a.example", headers: {a: "1"}}); api("/z", {headers: undefined});',
        OFETCH + 'const api = ofetch.create({baseURL: "https://a.example", query: {a: "1"}}); api("/z", {query: null});',
        OFETCH + 'const api = ofetch.create({baseURL: "https://a.example"}); api("https://b.example/z", {baseURL: undefined});',
        # Defaults the analysis cannot read completely.
        OFETCH + 'const api = ofetch.create({...base, baseURL: "https://a.example"}); api("/z");',
        # ofetch instances have no `extend`.
        'const api = $fetch.extend({baseURL: "https://a.example"}); api("/z");',
        # The library recognized by name only.
        'const api = ofetch.create({baseURL: "https://a.example"}); api("/z");',
    ],
)
def test_an_ofetch_instance_the_analysis_cannot_model_stays_a_candidate(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []
    rows = candidates(results)
    assert rows and {family for _, _, family in rows} == {"ofetch"}


# ------------------------------------------------------------------------ Nuxt's app base URL


@pytest.mark.parametrize(
    ("source", "states"),
    [
        ('$fetch("/api/x");', True),
        ('$fetch("api/x");', True),
        ('$fetch(`/api/${id}`);', True),
        ('$fetch("https://h.example/x");', False),
        ('$fetch("/x", {baseURL: "/api"});', False),
        ('import {useFetch} from "#app"; useFetch("/api/n");', True),
        ('import {useFetch} from "#app"; useFetch("/n", {baseURL: "https://h.example"});', False),
        ('const api = $fetch.create({headers: {a: "1"}}); api("/x");', True),
        ('const api = $fetch.create({baseURL: "/api"}); api("/x");', False),
        ('import {$fetch} from "#build/fetch"; $fetch("/api/b");', True),
        ('import {$fetch} from "#build/fetch"; const api = $fetch.create({headers: {a: "1"}}); api("/api/c");', True),
        # The library's own `$fetch` has no app base URL.
        (OFETCH + 'ofetch("/api/o");', False),
        ('import {$fetch} from "ofetch"; $fetch("/api/o");', False),
    ],
)
def test_a_relative_nuxt_target_states_the_app_base_url_assumption(source: str, states: bool) -> None:
    (row,) = _rows(analyze(source)[0])

    assert (NUXT_BASE in (row.metadata.get("projection_assumptions") or [])) is states


def test_a_build_fetch_import_is_nuxts_dollar_fetch() -> None:
    results, _ = analyze('import {$fetch} from "#build/fetch"; $fetch("/api/b", {method: "POST", body: {a: 1}});')

    (row,) = _rows(results)
    assert (row.extracted_value, row.metadata["method"]) == ("/api/b", "POST")
    assert row.metadata["provenance_assumptions"] == [IMPORTED, EXTERNAL]
    assert row.metadata["request_callee_basis"] == "module_import"
    assert row.metadata["request_client"] == "ofetch"


# ------------------------------------------------------------------- `useFetch` with `$fetch`


def test_use_fetch_with_a_modeled_instance_sends_through_it() -> None:
    source = (
        'import {useFetch} from "#app"; const api = $fetch.create({baseURL: "/api", headers: {a: "1"}});'
        ' useFetch("/u", {$fetch: api});'
    )
    results, _ = analyze(source)

    (row,) = _rows(results)
    assert row.extracted_value == "/api/u"
    # The imported `useFetch` and the global `$fetch` the instance is created from.
    assert row.metadata["provenance_assumptions"] == [IMPORTED, NUXT_GLOBAL, EXTERNAL]
    assert NUXT_BASE not in (row.metadata.get("projection_assumptions") or [])
    assert _headers(row.metadata["request_reconstruction"]) == [("a", "1", "default")]
    assert _url(row.metadata["request_reconstruction"]) == "/api/u"


def test_use_fetch_with_an_imported_instance_states_one_identity() -> None:
    (row,) = _rows(analyze(
        'import {useFetch} from "#app"; import {ofetch} from "ofetch";'
        ' const api = ofetch.create({baseURL: "https://a.example"}); useFetch("/u", {$fetch: api});'
    )[0])

    assert row.extracted_value == "https://a.example/u"
    assert row.metadata["provenance_assumptions"] == [IMPORTED, EXTERNAL]


@pytest.mark.parametrize(
    "source",
    [
        'import {useFetch} from "#app"; useFetch("/u", {$fetch: custom});',
        'import {useFetch} from "#app"; const api = $fetch.create(settings); useFetch("/u", {$fetch: api});',
    ],
)
def test_use_fetch_with_another_fetcher_stays_a_candidate(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []
    assert candidates(results)
