"""Literal clues in request contexts, one finding per lane per site, compiled GraphQL tags.

A path-shaped literal is reported when its context names it as a request target (an
endpoint-like object key, an endpoint map) even without a recognized client. Client
route tables, assets, file paths and message catalogs are not request contexts.
"""

from __future__ import annotations

import pytest

from bundleInspector.storage.models import Confidence
from tests.fixtures.wpa_lane_support import analyze, assumed, candidates, lane_a, literals, strict

_TRANSPORT = 'var gqlClient=new ApolloClient({uri:"https://graph.initech.dev/graphql"});'


def _graphql(source: str) -> list[tuple[str, str]]:
    results, _ = analyze(source)
    return [
        (item.extracted_value, item.confidence.value)
        for item in results
        if item.value_type == "graphql_operation"
    ]


# ---------------------------------------------------------------------------------------------
# Full URLs: API-like host labels and socket schemes
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "https://portal-api.globex.com/api",
        "https://api-gateway.contoso.com/",
        "https://my-api-gateway.internal.acme.io/v1/health",
        "wss://events.globex.com/stream",
        "ws://localhost:8080/socket",
    ],
)
def test_api_like_host_or_socket_url_literal_is_a_clue(url: str) -> None:
    results, _ = analyze(f'const u="{url}";')
    assert literals(results) == [("full_url", url)]


@pytest.mark.parametrize(
    "url",
    [
        "https://portal.globex.com/landing",
        "https://cdn.contoso.com/app.js",
        "https://www.contoso.com/",
        "https://capital.example.com/about",  # `api` only as a substring of a label
    ],
)
def test_ordinary_site_url_literal_is_not_a_clue(url: str) -> None:
    results, _ = analyze(f'const u="{url}";')
    assert literals(results) == []


# ---------------------------------------------------------------------------------------------
# Path literals in a request context
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "paths"),
    [
        (
            'const ENDPOINTS={orders:"/orders",exportAll:"/admin/exports/full",health:"/internal/healthz"};',
            ["/orders", "/admin/exports/full", "/internal/healthz"],
        ),
        (
            'const API_ROUTES={refresh:"/auth/refresh-token",refund:"/payments/refund"};',
            ["/auth/refresh-token", "/payments/refund"],
        ),
        ('const cfg={url:"/orders/latest",method:"GET"};', ["/orders/latest"]),
        ('const opts={endpoint:"/payments/refund",timeout:5};', ["/payments/refund"]),
        ('const o={action:"/login/submit"};', ["/login/submit"]),
        ('const cfg={baseURL:"/gateway",timeout:1};', ["/gateway"]),
        # `url`, `uri` and `path` name a request target only next to another request field.
        ('const cfg={uri:"/gateway/query",headers:h};', ["/gateway/query"]),
        ('const q={path:"/internal/metrics",method:"POST"};', ["/internal/metrics"]),
        ('function f(){return {url:"/reports/daily",type:"GET"}}', ["/reports/daily"]),
    ],
)
def test_path_literal_in_a_request_context_is_a_clue(source: str, paths: list[str]) -> None:
    results, _ = analyze(source)

    assert literals(results) == [("api_path", path) for path in paths]
    assert all("request_context" in item.tags for item in results)
    assert all(item.metadata["literal_context"] for item in results)
    # A literal clue is never a request.
    assert lane_a(results) == [] and candidates(results) == []


@pytest.mark.parametrize(
    "source",
    [
        # Client route tables.
        'const routes=[{path:"/settings/security",element:Se},{path:"/billing",component:Bi}];',
        'const r={path:"/dashboard",loadChildren:()=>import("./d")};',
        'const r={path:"/old",redirect:"/new"};',
        'const r={path:"/team",meta:{auth:true},children:[]};',
        # `path` or `url` without any request field.
        'const q={path:"/internal/metrics"};',
        'const item={title:"About",url:"/about/company"};',
        # Assets, files, MIME types.
        'const icon={url:"/static/img/logo.svg"};const css={url:"/assets/app.css"};',
        'const file={path:"/usr/local/lib/x.so",mime:"application/json"};',
        'const ENDPOINTS={logo:"/static/logo.png",doc:"/docs/readme.md"};',
        # Navigation links and message catalogs.
        'const link={href:"/about/team",label:"Team"};',
        'const messages={orders:"/orders",title:"Orders"};',
        # Regular expression sources and module specifiers.
        r'const rx=/\/api\/v1\/users/;const t="text/html";const p="./relative/module";',
    ],
)
def test_look_alike_literal_outside_a_request_context_is_not_a_clue(source: str) -> None:
    results, _ = analyze(source)
    assert literals(results) == []
    assert lane_a(results) == [] and candidates(results) == []


def test_route_config_path_is_no_longer_misread_as_a_config_endpoint() -> None:
    # `/settings/...` matches the configuration path family; in a route table it is a page.
    results, _ = analyze('const routes=[{path:"/settings/security",element:Se}];')
    assert literals(results) == []
    # Outside a route table the same literal stays a configuration path clue.
    results, _ = analyze('const where="/settings/security";')
    assert literals(results) == [("api_path", "/settings/security")]


# ---------------------------------------------------------------------------------------------
# One finding per lane per site
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("prefix", "lane"),
    [("", "strict"), ("window.state=1;", "assumed"), ("window[k]=v;", "candidate")],
)
def test_xhr_site_is_reported_once_in_exactly_one_lane(prefix: str, lane: str) -> None:
    results, _ = analyze(prefix + 'var x=new XMLHttpRequest;x.open("PUT","/api/internal/settings");x.send("a")')

    rows = {
        "strict": strict(results),
        "assumed": assumed(results),
        "candidate": [(value, method) for value, method, _ in candidates(results)],
    }
    assert rows.pop(lane) == [("/api/internal/settings", "PUT")]
    assert all(not other for other in rows.values())
    # The request owns the literal: no separate literal clue for the same site.
    assert literals(results) == []


def test_literal_already_published_as_a_request_is_not_repeated() -> None:
    results, _ = analyze(
        'window.q.push(function(){fetch("/api/v2/items",{method:"POST"})});const also="/api/v2/items";'
    )
    assert assumed(results) == [("/api/v2/items", "POST")]
    assert literals(results) == []


# ---------------------------------------------------------------------------------------------
# GraphQL operations in compiled tagged templates
# ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "operation"),
    [
        (
            'var a,i=n(1),s=Object(i.gql)(a||(a=c(["\\n  mutation DeleteUser($id: ID!) {\\n'
            '    deleteUser(id: $id) { id }\\n  }\\n"])));',
            "mutation DeleteUser",
        ),
        (
            'var b,i=n(1),q=(0,i.gql)(b||(b=_taggedTemplateLiteral(["\\n  query AdminUsers '
            '{ users { id email role } }\\n"])));',
            "query AdminUsers",
        ),
        (
            'function _templateObject(){var data=_taggedTemplateLiteral(["query Me { me { id } }"]);'
            "_templateObject=function(){return data};return data}var q=gql(_templateObject());",
            "query Me",
        ),
        ('var s=Object(i.gql)(["query Plain { a { b } }"]);', "query Plain"),
    ],
    ids=["object-wrapper", "indirect-call", "template-object-function", "plain-array"],
)
def test_compiled_gql_tag_call_yields_its_operation(source: str, operation: str) -> None:
    # The document is an operation because this file also holds the transport that sends it.
    source += _TRANSPORT
    results, _ = analyze(source)

    assert _graphql(source) == [(operation, "medium")]
    (row,) = [item for item in results if item.value_type == "graphql_operation"]
    assert row.confidence == Confidence.MEDIUM
    assert row.tags == ["graphql", operation.split()[0], "compiled-tag"]
    assert row.metadata["source"] == "compiled_gql_tag"
    assert row.metadata["tag_basis"] == "name_convention"
    assert row.metadata["operation_name"] == operation.split()[1]


@pytest.mark.parametrize(
    "transport",
    [
        'var l=new i.ApolloClient({uri:"https://graph.initech.dev/graphql"});',
        "function load(c){return c.query({query:s})}",
        "function Page(){return useQuery(s)}",
        "function save(c){return c.mutate({mutation:s,variables:{id:1}})}",
    ],
    ids=["client-construction", "client-query", "document-hook", "client-mutate"],
)
def test_compiled_document_attaches_to_a_transport_in_the_same_file(transport: str) -> None:
    source = 'var a,i=n(1),s=Object(i.gql)(a||(a=c(["query Attached { viewer { id } }"])));' + transport
    assert _graphql(source) == [("query Attached", "medium")]


@pytest.mark.parametrize(
    "source",
    [
        # A compiled tag whose document no transport in this file sends (corpus policy).
        'var a,i=n(3402),s=Object(i.gql)(a||(a=c(["query OrphanReport { report { id } }"])));t.ORPHAN=s;',
        'var a,i=n(1),s=Object(i.gql)(a||(a=c(["query Orphan { a { b } }"])));cache.query("users");',
        # A document that no tag and no transport is attached to.
        'const doc="query Unattached { secret { id } }";' + _TRANSPORT,
        'const o={query:"mutation Raw { wipe }"};',
        # The same template-object shape under another callee name, with text that is not an
        # executable document (a renamed tag whose text is one is an operation since FIX-R3A,
        # see test_renamed_tag_with_an_executable_document_is_a_shape_operation).
        'var s=Object(i.format)(a||(a=c(["query the server for { results }"])));' + _TRANSPORT,
        # A tag call whose template is not a GraphQL document.
        'var s=Object(i.gql)(a||(a=c(["just some text that is not a document"])));' + _TRANSPORT,
        # More than one argument is not a tag call on a template object.
        'var s=Object(i.gql)(["query Two { a { b } }"],extra);' + _TRANSPORT,
    ],
)
def test_unattached_document_or_look_alike_call_is_not_an_operation(source: str) -> None:
    assert _graphql(source) == []


def test_renamed_tag_with_an_executable_document_is_a_shape_operation() -> None:
    # FIX-R3A (R3-03): production builds rename the tag; the document's own shape identifies it.
    source = 'var s=Object(i.format)(a||(a=c(["query NotGql { x { id } }"])));' + _TRANSPORT
    assert _graphql(source) == [("query NotGql", "medium")]
    results, _ = analyze(source)
    (row,) = [item for item in results if item.value_type == "graphql_operation"]
    assert row.metadata["tag_basis"] == "shape"
    assert row.metadata["source"] == "compiled_tag"


def test_source_level_tag_keeps_its_authenticated_result() -> None:
    # The proof lane already reports a source-level tag; the compiled path adds nothing.
    source = 'import {gql} from "@apollo/client";const q=gql`query Direct { viewer { id } }`;client.query({query:q});'
    assert [name for name, _ in _graphql(source)] == ["query Direct"]
