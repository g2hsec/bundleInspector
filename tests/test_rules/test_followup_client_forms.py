"""ky and ofetch reached through CommonJS, namespace and alias forms, ofetch's `.raw`, and the
`Accept` header that ky's body shortcuts set.

`require("ofetch")` returns the module's exports and `require("ky")` its namespace, whose `default`
is ky: a call of `ofetch`/`$fetch` read from the former or of `default` read from the latter, of an
ES namespace member (`import * as m from "ofetch"; m.ofetch(...)`), and of a binding that holds one
of these (destructured, a member, an alias of an import or of Nuxt's `$fetch` global) is a call of
the established client under the same named assumptions as its import. `require("ky")` itself is a
namespace in ESM interop: a verb on it stays a ky candidate. In-file evidence against the binding
or the member keeps the call out of Lane A.

`$fetch.raw(...)` sends the request `$fetch(...)` sends and returns the whole response: it is the
same request site. ofetch's export `fetch` and a client's `.native` are the platform's `fetch`:
the client's `baseURL` and headers do not apply (ofetch 1.0.0, 1.3.4 and 1.5.1). ky's `.json()`,
`.text()`, `.formData()`, `.arrayBuffer()` and `.blob()` set the `Accept` header before ky
dispatches the request, unless it is already set; `.bytes()` exists only where the runtime has
`Response.prototype.bytes`, so its header is a note, not a claim.
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.storage.models import Finding
from tests.fixtures.wpa_lane_support import LANE_A_TYPES, analyze, candidates, lane_a
from tests.test_rules.test_global_request_values import _analyze

EXTERNAL = "external_code_preserves_network_globals"
NUXT_GLOBAL = "nuxt_global_fetch_is_ofetch"
IMPORTED = "imported_module_is_named_library"
KY = 'import ky from "ky"; '


def _rows(results: list[Any]) -> list[Any]:
    return [item for item in results if item.value_type in LANE_A_TYPES]


def _request(source: str) -> Finding:
    rows = [item for item in _analyze(source) if item.value_type == "api_endpoint"]
    assert len(rows) == 1, [(row.value_type, row.extracted_value) for row in _analyze(source)]
    return rows[0]


def _headers(finding: Finding) -> list[tuple[str, str, str]]:
    reconstruction = finding.metadata["request_reconstruction"]
    return [(item["name"], item["value"], item["source"]) for item in reconstruction["headers"]]


# --------------------------------------------------------------------- CommonJS and namespace


@pytest.mark.parametrize(
    ("source", "url", "method", "client"),
    [
        ('const {ofetch} = require("ofetch"); ofetch("/api/o");', "/api/o", "GET", "ofetch"),
        ('const {$fetch: f} = require("ofetch"); f("/api/o", {method: "POST"});', "/api/o", "POST", "ofetch"),
        ('const m = require("ohmyfetch"); m.ofetch("/api/o");', "/api/o", "GET", "ofetch"),
        ('require("ofetch").$fetch("/api/o");', "/api/o", "GET", "ofetch"),
        ('const f = require("ofetch").ofetch; f("/api/o", {method: "DELETE"});', "/api/o", "DELETE", "ofetch"),
        ('import * as m from "ofetch"; m.ofetch("/api/o");', "/api/o", "GET", "ofetch"),
        ('const ky = require("ky").default; ky.get("api/k");', "api/k", "GET", "ky"),
        ('const {default: ky} = require("ky"); ky("api/k", {method: "post"});', "api/k", "POST", "ky"),
        ('require("ky").default.post("api/k", {json: {a: 1}});', "api/k", "POST", "ky"),
        ('import * as k from "ky"; k.default.put("api/k");', "api/k", "PUT", "ky"),
        # An alias of an import is the import.
        (KY + 'const k = ky; k.get("api/k");', "api/k", "GET", "ky"),
        ('import {ofetch} from "ofetch"; const f = ofetch; f("/api/o");', "/api/o", "GET", "ofetch"),
        # An instance created from a required client.
        ('const {ofetch} = require("ofetch"); const api = ofetch.create({baseURL: "https://a.example"}); api("/x");',
         "https://a.example/x", "GET", "ofetch"),
        ('const ky = require("ky").default; const api = ky.create({prefixUrl: "https://a.example"}); api.get("x");',
         "https://a.example/x", "GET", "ky"),
    ],
)
def test_a_required_namespace_or_aliased_client_is_the_imported_client(
    source: str, url: str, method: str, client: str,
) -> None:
    results, _ = analyze(source)

    (row,) = _rows(results)
    assert (row.extracted_value, row.metadata["method"]) == (url, method)
    assert "provenance-assumed" in row.tags
    assert row.metadata["provenance_assumptions"] == [IMPORTED, EXTERNAL]
    assert row.metadata["request_callee_basis"] == "module_import"
    assert row.metadata["request_client"] == client
    assert candidates(results) == []


def test_an_alias_of_nuxt_s_global_is_nuxt_s_fetch() -> None:
    results, _ = analyze('const f = $fetch; f("/api/o", {method: "POST", body: {a: 1}});')

    (row,) = _rows(results)
    assert (row.extracted_value, row.metadata["method"]) == ("/api/o", "POST")
    assert row.metadata["provenance_assumptions"] == [NUXT_GLOBAL, EXTERNAL]
    assert row.metadata["request_client"] == "ofetch"


@pytest.mark.parametrize(
    "source",
    [
        # `require("ky")` is ky's namespace in ESM interop: its verbs are a convention.
        'const ky = require("ky"); ky.get("api/k");',
        'const k = require("ky"); k.post("api/k", {json: {a: 1}});',
    ],
)
def test_a_verb_on_ky_s_namespace_stays_a_ky_candidate(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []
    assert [family for _, _, family in candidates(results)] == ["ky"]


@pytest.mark.parametrize(
    "source",
    [
        # In-file evidence against the binding or the member.
        'const m = require("ofetch"); m.ofetch = custom; m.ofetch("/api/o");',
        'let {ofetch} = require("ofetch"); ofetch = custom; ofetch("/api/o");',
        'const f = $fetch; window.$fetch = custom; f("/api/o");',
        # Not the library's own module, a shadowed or dynamic `require`.
        'const {ofetch} = require("./ofetch"); ofetch("/api/o");',
        'function load(require) { const {ofetch} = require("ofetch"); ofetch("/api/o"); }',
        'const {ofetch} = require(name); ofetch("/api/o");',
        # A member that is not the client.
        'const m = require("ofetch"); m.createFetch("/api/o");',
        'const k = require("ky").HTTPError; k("api/k");',
    ],
)
def test_other_require_forms_publish_no_assumed_request(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []


# ------------------------------------------------------------------------------------- .raw


@pytest.mark.parametrize(
    ("source", "url", "method", "identity"),
    [
        ('$fetch.raw("/api/r");', "/api/r", "GET", NUXT_GLOBAL),
        ('window.$fetch.raw("/api/r", {method: "POST", body: {a: 1}});', "/api/r", "POST", NUXT_GLOBAL),
        ('import {ofetch} from "ofetch"; ofetch.raw("/api/r", {method: "PATCH"});', "/api/r", "PATCH", IMPORTED),
        ('const {$fetch} = require("ofetch"); $fetch.raw("/api/r");', "/api/r", "GET", IMPORTED),
        ('import {ofetch} from "ofetch"; const api = ofetch.create({baseURL: "https://a.example"}); api.raw("/x");',
         "https://a.example/x", "GET", IMPORTED),
    ],
)
def test_raw_sends_the_request_the_plain_call_sends(source: str, url: str, method: str, identity: str) -> None:
    results, _ = analyze(source)

    (row,) = _rows(results)
    assert (row.extracted_value, row.metadata["method"]) == (url, method)
    assert row.metadata["provenance_assumptions"] == [identity, EXTERNAL]
    assert row.metadata["request_client"] == "ofetch"


def test_raw_of_a_name_alone_stays_a_candidate() -> None:
    results, _ = analyze('ofetch.raw("/api/r");')

    assert lane_a(results) == []
    assert [family for _, _, family in candidates(results)] == ["ofetch"]


@pytest.mark.parametrize(
    "source",
    [
        '$fetch.raw = custom; $fetch.raw("/api/r");',
        'window.$fetch = custom; $fetch.raw("/api/r");',
        'function $fetch(){} $fetch.raw("/api/r");',
    ],
)
def test_a_replaced_raw_member_or_client_publishes_no_assumed_request(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []


def test_a_raw_request_through_nuxt_s_fetch_rests_on_the_app_base_url() -> None:
    finding = _request('$fetch.raw("/api/r");')

    assert "nuxt_app_base_url_is_root" in finding.metadata["projection_assumptions"]


# ----------------------------------------------------------------------- .native and `fetch`


@pytest.mark.parametrize(
    ("source", "method", "identity"),
    [
        ('import {ofetch} from "ofetch"; ofetch.native("/api/n", {method: "POST"});', "POST", IMPORTED),
        ('import {fetch} from "ofetch"; fetch("/api/n", {method: "PUT"});', "PUT", IMPORTED),
        ('import * as m from "ofetch"; m.fetch("/api/n");', "GET", IMPORTED),
        ('const {fetch: f} = require("ofetch"); f("/api/n");', "GET", IMPORTED),
        ('import {ofetch} from "ofetch"; const f = ofetch.native; f("/api/n");', "GET", IMPORTED),
        ('$fetch.native("/api/n");', "GET", NUXT_GLOBAL),
        ('import {ofetch} from "ofetch"; const api = ofetch.create({baseURL: "https://a.example", headers: {x: "1"}});'
         ' api.native("/api/n");', "GET", IMPORTED),
    ],
)
def test_the_native_fetch_of_ofetch_sends_the_call_alone(source: str, method: str, identity: str) -> None:
    row = _request(source)

    assert (row.extracted_value, row.metadata["method"]) == ("/api/n", method)
    assert row.metadata["provenance_assumptions"] == [identity, EXTERNAL]
    assert "nuxt_app_base_url_is_root" not in row.metadata.get("projection_assumptions", [])
    assert _headers(row) == []


@pytest.mark.parametrize(
    "source",
    [
        'ofetch.native("/api/n");',
        'import {ofetch} from "ofetch"; const api = ofetch.create({}, {fetch: custom}); api.native("/api/n");',
    ],
)
def test_the_native_fetch_of_an_unknown_client_stays_a_candidate(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == []
    assert candidates(results) == [("/api/n", "GET", "fetch")]


@pytest.mark.parametrize(
    "source",
    [
        'window.fetch = custom; $fetch.native("/api/n");',
        'import {ofetch} from "ofetch"; ofetch.native = custom; ofetch.native("/api/n");',
        'window.fetch = custom; $fetch = custom; $fetch.native("/api/n");',
        'device.native("/api/n");',
    ],
)
def test_a_replaced_native_fetch_is_no_request(source: str) -> None:
    results, _ = analyze(source)

    assert lane_a(results) == [] and candidates(results) == []


# ---------------------------------------------------------------------- ky body shortcuts


@pytest.mark.parametrize(
    ("shortcut", "accept"),
    [
        ("json", "application/json"),
        ("text", "text/*"),
        ("formData", "multipart/form-data"),
        ("arrayBuffer", "*/*"),
        ("blob", "*/*"),
    ],
)
def test_a_ky_body_shortcut_sets_the_accept_header(shortcut: str, accept: str) -> None:
    finding = _request(KY + f'async function f() {{ return await ky.get("api/k").{shortcut}(); }}')

    assert _headers(finding) == [("accept", accept, "default")]
    assert finding.metadata["request_contract"]["headers"] == {"accept": accept}


def test_the_accept_header_follows_the_json_content_type() -> None:
    finding = _request(KY + 'ky.post("api/k", {json: {a: 1}}).json();')

    assert _headers(finding) == [
        ("content-type", "application/json", "default"), ("accept", "application/json", "default"),
    ]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        # A header the call or the instance sets is kept.
        (KY + 'ky.get("api/k", {headers: {Accept: "text/html"}}).json();', [("Accept", "text/html", "literal")]),
        (KY + 'const api = ky.create({prefixUrl: "https://a.example", headers: {accept: "x/y"}});'
              ' api.get("k").json();', [("accept", "x/y", "default")]),
        # One the call deletes (`undefined`) is set again by the shortcut.
        (KY + 'const api = ky.create({prefixUrl: "https://a.example", headers: {accept: "x/y"}});'
              ' api.get("k", {headers: {accept: undefined}}).json();', [("accept", "application/json", "default")]),
        # Through parentheses, a type assertion and optional chaining.
        (KY + '(ky.get("api/k"))?.json();', [("accept", "application/json", "default")]),
        # A shortcut read later, on another value, or on the awaited response sets nothing here.
        (KY + 'const p = ky.get("api/k"); p.json();', []),
        (KY + 'ky.get("api/k").then((r) => r.json());', []),
        (KY + 'async function f() { const r = await ky.get("api/k"); return r.json(); }', []),
        (KY + 'ky.get("api/k").json;', []),
    ],
)
def test_the_accept_header_is_the_shortcut_s_only_when_nothing_else_sets_it(
    source: str, expected: list[tuple[str, str, str]],
) -> None:
    assert _headers(_request(source)) == expected


def test_bytes_sets_its_accept_header_only_where_the_runtime_has_it() -> None:
    finding = _request(KY + 'ky.get("api/k").bytes();')

    assert _headers(finding) == []
    assert any(".bytes()" in note for note in finding.metadata["request_contract"]["notes"])


def test_a_ky_body_shortcut_on_a_typescript_assertion_sets_the_accept_header() -> None:
    results, _ = analyze(KY + 'const data = (ky.get("api/k") as any).json();', language_hint="typescript")

    (row,) = _rows(results)
    assert row.metadata["request_contract"]["headers"] == {"accept": "application/json"}
