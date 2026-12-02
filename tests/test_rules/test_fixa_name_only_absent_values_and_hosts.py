"""FIX-A S-3a / S-3b / S-5 (routed from REVIEW-R1 §2, verified as real defects).

* S-3a: the name-only fallback no longer publishes another object's `fetch` member or a call
  on a receiver this file defines as a container / literal / own class method; an ambiguous
  `fetch` member is at most an unverified candidate.
* S-3b: an unresolved binding is never published as the text `undefined` / `null`.
* S-5: an API host is a whole `api.` / `graphql.` / `ws.` label (HIGH) or a label with `api` as
  a hyphen-delimited part (MEDIUM); any other token inside a hyphenated label is no API evidence.
"""

from __future__ import annotations

import pytest

from bundleInspector.storage.models import Confidence
from tests.fixtures.wpa_lane_support import analyze, candidates, lane_a, literals

# ------------------------------------------------------------------------------- S-3a


@pytest.mark.parametrize(
    "source",
    [
        'const api = { users: new Map() };\nexport const v = api.users.get("/users/nested-map");\n',
        'const http = { seen: new Set() };\nhttp.seen.delete("/users/http-set");\n',
        'const client = { byUrl: new WeakMap() };\nclient.byUrl.delete("/users/client-weakmap");\n',
        'const api = new Map();\napi.get("/users/api-map");\n',
        'const api = { get(k){ return cache[k]; } };\napi.get("/users/api-literal");\n',
        'const svc = { fetch(u){ return table[u]; } };\nsvc.fetch("/users/local-obj-fetch");\n',
        'export class A { fetch(u){ return u; } run(){ return this.fetch("/users/this-fetch"); } }\n',
        'store.fetch("/users/store-fetch");\n',
        'export class S { load(){ return this.cache.fetch("/users/this-cache-fetch"); } }\n',
    ],
    ids=[
        "map-member", "set-member", "weakmap-member", "map-receiver", "literal-method", "object-fetch",
        "own-class-fetch", "store-fetch", "cache-fetch",
    ],
)
def test_provably_non_network_member_calls_are_silent(source: str) -> None:
    results, _ = analyze(source)
    assert lane_a(results) == [] and candidates(results) == []


@pytest.mark.parametrize(
    ("source", "value"),
    [
        ('export function f(repo){ return repo.fetch("/users/repo-fetch"); }\n', "/users/repo-fetch"),
        ('router.fetch("/users/router-fetch");\n', "/users/router-fetch"),
        ('model.fetch({ url: "/users/backbone" });\n', "/users/backbone"),
        ('n.g.fetch("/users/webpack-global");\n', "/users/webpack-global"),
    ],
    ids=["parameter", "router", "backbone-options", "webpack-global"],
)
def test_ambiguous_fetch_member_is_at_most_a_candidate(source: str, value: str) -> None:
    results, _ = analyze(source)
    assert lane_a(results) == []
    assert (value, "GET", "fetch") in candidates(results)


@pytest.mark.parametrize(
    "source",
    [
        'export class A { run(){ return this.fetch("/api/this-fetch-nodef"); } }\n',
        'class C extends Unknown{run(){this.fetch("/api/unknown-base")}}\n',
    ],
    ids=["no-definition", "unknown-base"],
)
def test_this_fetch_without_an_own_definition_stays_a_literal_clue(source: str) -> None:
    results, _ = analyze(source)
    assert lane_a(results) == [] and candidates(results) == []
    assert [row for row in literals(results) if row[0] == "api_path"]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('window.fetch("/users/window-fetch");\n', ("/users/window-fetch", "GET")),
        ('self.fetch("/users/self-fetch");\n', ("/users/self-fetch", "GET")),
        ('globalThis.fetch("/users/globalthis-fetch");\n', ("/users/globalthis-fetch", "GET")),
        ('api.get("/users/api-get");\n', ("/users/api-get", "GET")),
        ('const net = { fetch: window.fetch.bind(window) };\nnet.fetch("/users/bound-fetch");\n', ("/users/bound-fetch", "GET")),
    ],
    ids=["window", "self", "globalthis", "hinted-global-client", "bound-native-member"],
)
def test_real_transports_keep_their_requests(source: str, expected: tuple) -> None:
    results, _ = analyze(source)
    assert expected in lane_a(results)


# ------------------------------------------------------------------------------- S-3b


@pytest.mark.parametrize(
    "source",
    [
        "var endpoint;\nexport function init(x){ endpoint = x; }\nexport function go(){ return fetch(endpoint); }\n",
        "let endpoint;\nexport function init(x){ endpoint = x; }\nexport function go(){ return fetch(endpoint); }\n",
        "var u;\nfetch(u);\n",
        "let endpoint = null;\nexport function init(x){ endpoint = x; }\nexport function go(){ return fetch(endpoint); }\n",
        'let base;\nexport function set(b){ base = b; }\nexport function go(){ return fetch(base + "/users/concat-undefined"); }\n',
        "let id;\nexport function set(v){ id = v; }\nexport function go(){ return fetch(`/users/${id}/tpl`); }\n",
        "let endpoint;\nexport function init(x){ endpoint = x; }\nexport function go(){ return fetch(endpoint).then((r) => r.json()); }\n",
    ],
    ids=[
        "closure-var", "closure-let", "script-global-var", "null-initializer", "concatenation", "template",
        "chained-then",
    ],
)
def test_unresolved_binding_is_never_published_as_absent_text(source: str) -> None:
    results, _ = analyze(source)
    rows = lane_a(results)
    assert rows
    for result in results:
        if result.value_type == "api_endpoint":
            segments = result.extracted_value.replace("${...}", "/").replace("${dynamic}", "/").split("/")
            assert "undefined" not in segments and "null" not in segments, result.extracted_value
            assert result.confidence != Confidence.HIGH


def test_request_object_built_from_an_unresolved_binding_has_no_absent_text() -> None:
    # The target of `new Request(endpoint)` is not rendered as text at all: the row keeps
    # the strict lane's `${dynamic}` (and its confidence) exactly as before FIX-A.
    results, _ = analyze(
        "let endpoint;\nexport function init(x){ endpoint = x; }\n"
        "export function go(){ return fetch(new Request(endpoint)); }\n"
    )
    assert lane_a(results) == [("${dynamic}", "GET")]


@pytest.mark.parametrize(
    "source",
    [
        "fetch(undefined);\n",
        "const cfg = {};\nexport function go(){ return fetch(cfg.endpoint); }\n",
        'export function go(){ const parts = ["/x"]; parts.length = 0; return fetch(parts[0]); }\n',
    ],
    ids=["explicit-undefined", "member-of-unmutated-local-object", "emptied-local-array"],
)
def test_value_that_is_exactly_absent_at_the_call_keeps_its_text(source: str) -> None:
    results, _ = analyze(source)
    for result in results:
        if result.value_type == "api_endpoint" and "${" not in result.extracted_value:
            assert result.extracted_value in {"undefined", "null"}


def test_literal_text_that_spells_undefined_is_kept() -> None:
    results, _ = analyze('fetch("/users/undefined/literal");\n')
    assert lane_a(results) == [("/users/undefined/literal", "GET")]


def test_partially_literal_target_keeps_its_text_around_the_placeholder() -> None:
    results, _ = analyze(
        'let base;\nexport function set(b){ base = b; }\nexport function go(){ return fetch(base + "/users/concat-undefined"); }\n'
    )
    assert ("${...}/users/concat-undefined", "GET") in lane_a(results)


# ------------------------------------------------------------------------------- S-5


@pytest.mark.parametrize(
    "url",
    [
        "https://ws-na.amazon-adsystem.example/widgets",
        "https://rest-assured.example.io/docs",
        "https://web-socket-test.example.com/",
        "https://rest-of-world.example.org/news",
        "https://live-socket.example.com/",
    ],
)
def test_hyphen_token_inside_a_label_is_no_api_evidence(url: str) -> None:
    results, _ = analyze(f'const u = "{url}";\n')
    assert ("full_url", url) not in literals(results)


@pytest.mark.parametrize(
    ("url", "confidence"),
    [
        ("https://api.example.com", Confidence.HIGH),
        ("https://graphql.example.com/", Confidence.HIGH),
        ("https://www.example.com/api/users", Confidence.HIGH),
        ("https://portal-api.globex.com/api", Confidence.HIGH),
        ("wss://events.globex.com/stream", Confidence.HIGH),
        ("https://api-v2.example.com", Confidence.MEDIUM),
        ("https://api-gateway.contoso.com/", Confidence.MEDIUM),
        ("https://staging-api.umbrella.com/v1", Confidence.MEDIUM),
        ("https://orders-api-internal.example.com/", Confidence.MEDIUM),
    ],
)
def test_api_hosts_and_paths_stay_clues_with_honest_confidence(url: str, confidence: Confidence) -> None:
    results, _ = analyze(f'const u = "{url}";\n')
    rows = [result for result in results if result.value_type == "full_url" and result.extracted_value == url]
    assert len(rows) == 1
    assert rows[0].confidence == confidence
