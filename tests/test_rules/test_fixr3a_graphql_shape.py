"""FIX-R3A R3-03: GraphQL operations behind a renamed tag or in a request body.

Production builds rename the `gql` tag (`(0, r.Ps)(i || (i = (0, o.Z)([...])))`, ``r.ZP`...` ``),
so the name convention cannot recognize the tag. Whatever the tag's name, a template whose joined
strings parse as an executable GraphQL document is now an operation with ``tag_basis: shape`` at
medium confidence, as is a document sent as the `query` member of a request body. The file must
still send GraphQL (corpus policy); a renamed client is recognized by its GraphQL endpoint. The
`gql` / `graphql` name-convention path is unchanged.
"""

from __future__ import annotations

import pytest

from bundleInspector.rules.detectors import endpoints
from bundleInspector.storage.models import Confidence
from tests.fixtures.wpa_lane_support import analyze

_MANGLED_CLIENT = 'var u=new r.fe({uri:"https://graph.example.test/graphql",cache:new r.h4});'


def _accepts(text: str) -> bool:
    recognizer = endpoints._GraphQLExecutableDocument
    return bool(recognizer.accepts(text))


def _operations(source: str) -> list[tuple[str, str, str, str, tuple[str, ...]]]:
    results, _ = analyze(source)
    return sorted(
        (
            result.extracted_value, result.confidence.value,
            str((result.metadata or {}).get("tag_basis", "")), str((result.metadata or {}).get("source", "")),
            tuple(result.tags),
        )
        for result in results
        if result.value_type == "graphql_operation"
    )


# ------------------------------------------------------------------------- strict recognizer

_BLOCK = '"""'


@pytest.mark.parametrize(
    "document",
    [
        "mutation DeleteUser($id: ID!) {\n  deleteUser(id: $id) { ok }\n}",
        "query AdminUsers($first: Int = 10) { adminUsers(first: $first) { id email role } }",
        "query Me{me{id email}}",
        "{ me { id } }",
        "fragment F on User { id ...G ... on Admin { level } }",
        'query Q($a: [String!]! @x) @d(if: true) { a(b: {c: [1, 2.5e3, "s", ENUM, null, $v]}) @include(if: $a) { x: y } }',
        "query Q { a(s: " + _BLOCK + "block \\" + _BLOCK + " text \\d+" + _BLOCK + ") }",
        "# comment\n query Q { a } , # trailing",
        "subscription S { tick }",
    ],
)
def test_executable_documents_are_recognized(document: str) -> None:
    assert _accepts(document)


@pytest.mark.parametrize(
    "text",
    [
        "query the server for { results }",
        "\n  color: red;\n",
        '{"a": 1}',
        "just some text that is not a document",
        "type User { id: ID }",
        "query { }",
        "query Q { a ",
        "query Q { a } }",
        "fragment on on X { a }",
        "query Q($a: Int) { a(x: 1abc) }",
        "",
        "<div>{ a }</div>",
        "{ a(x: ...) }",
        "query Q { a(s: " + _BLOCK + "unterminated) }",
        "{" * 5000,
    ],
)
def test_text_that_is_not_an_executable_document_is_rejected(text: str) -> None:
    assert not _accepts(text)


def test_recognizer_is_bounded_on_hostile_input() -> None:
    deep = "{a" * 3000 + "}" * 3000
    assert not _accepts(deep)
    assert not _accepts("query Q { a(s: " + _BLOCK + "\\" * 15000 + ")}")
    assert not _accepts("x" * 20_001)


# ---------------------------------------------------------------------------- renamed tags

_SHAPE_TAG = ("graphql", "compiled-tag")


@pytest.mark.parametrize(
    ("source", "operations"),
    [
        (
            'var r=n(8822),o=n(4087);let i;const s=(0,r.Ps)(i||(i=(0,o.Z)(["\\n  mutation DeleteUser($id: ID!) '
            '{\\n    deleteUser(id: $id) { ok }\\n  }\\n"])));' + _MANGLED_CLIENT,
            [("mutation DeleteUser", "compiled_tag", ("graphql", "mutation", "compiled-tag"))],
        ),
        (
            "function _templateObject(){var d=_taggedTemplateLiteral([\"query Babel { me { id } }\"]);"
            "_templateObject=function(){return d};return d}var q=(0,r.Ps)(_templateObject());" + _MANGLED_CLIENT,
            [("query Babel", "compiled_tag", ("graphql", "query", "compiled-tag"))],
        ),
        (
            "var r=n(8822);const s=r.ZP`query Me{me{id email}}`;" + _MANGLED_CLIENT,
            [("query Me", "tagged_template", ("graphql", "query", "tagged-template"))],
        ),
        (
            "var r=n(8822);const s=(0,r.Ps)`mutation DeleteOrder($id: ID!){deleteOrder(id:$id){ok}}`;"
            'export const send=()=>fetch("/graphql",{method:"POST",body:"{}"});',
            [("mutation DeleteOrder", "tagged_template", ("graphql", "mutation", "tagged-template"))],
        ),
        (
            'var s=Object(i.format)(a||(a=c(["query Renamed { x { id } }"])));'
            'var l=new ApolloClient({uri:"https://graph.example.test/graphql"});',
            [("query Renamed", "compiled_tag", ("graphql", "query", "compiled-tag"))],
        ),
    ],
    ids=["compiled-template-object", "babel-template-object-function", "member-tag", "sequence-tag", "known-client"],
)
def test_a_renamed_tag_whose_text_is_a_document_is_an_operation(
    source: str, operations: list[tuple[str, str, tuple[str, ...]]],
) -> None:
    assert _operations(source) == [
        (value, Confidence.MEDIUM.value, "shape", origin, tags) for value, origin, tags in operations
    ]


@pytest.mark.parametrize(
    "source",
    [
        # Corpus policy: a document that no transport in this file sends is not an operation.
        'var r=n(8822),o=n(4087);let i;const s=(0,r.Ps)(i||(i=(0,o.Z)(["query Orphan { a { b } }"])));t.X=s;',
        "var r=n(8822);const s=r.ZP`query Orphan2 { a }`;t.X=s;",
        # Text that is not an executable document, under any tag.
        "var p=r.ZP.div`\n  color: red;\n`;" + _MANGLED_CLIENT,
        'var s=Object(i.format)(a||(a=c(["query the server for { results }"])));' + _MANGLED_CLIENT,
        "var s=r.ZP`<b>{ name }</b>`;" + _MANGLED_CLIENT,
        # The name-convention path is unchanged: a `gql` document without a transport stays out.
        'var a,i=n(3402),s=Object(i.gql)(a||(a=c(["query OrphanReport { report { id } }"])));t.ORPHAN=s;',
    ],
)
def test_unattached_or_non_document_templates_are_not_operations(source: str) -> None:
    assert _operations(source) == []


def test_the_name_convention_path_keeps_its_basis() -> None:
    source = (
        'var a,i=n(1),s=Object(i.gql)(a||(a=c(["query Named { a { b } }"])));'
        'var l=new ApolloClient({uri:"https://graph.example.test/graphql"});'
    )
    assert _operations(source) == [
        ("query Named", "medium", "name_convention", "compiled_gql_tag", ("graphql", "query", "compiled-tag")),
    ]


# --------------------------------------------------------------------------- request bodies


def test_a_document_sent_in_a_fetch_body_is_an_operation() -> None:
    source = (
        'const Q="query GetInvoice($id: ID!) { invoice(id: $id) { total } }";'
        'export const g=id=>fetch("/graphql",{method:"POST",headers:{"Content-Type":"application/json"},'
        "body:JSON.stringify({query:Q,variables:{id}})});"
    )
    assert _operations(source) == [
        ("query GetInvoice", "medium", "shape", "request_body", ("graphql", "query", "request-body")),
    ]


@pytest.mark.parametrize(
    "source",
    [
        'const Q="find all invoices";export const g=()=>fetch("/graphql",{method:"POST",body:JSON.stringify({query:Q})});',
        'export const g=q=>fetch("/graphql",{method:"POST",body:JSON.stringify({query:q})});',
        'const o={query:"mutation Raw { wipe }"};',
    ],
)
def test_a_body_without_a_static_document_is_not_an_operation(source: str) -> None:
    assert _operations(source) == []
