"""FIX-R3A2 item 3: a `gql` / `graphql` tag whose only transport is a renamed client is reported.

FIX-R3A recognized a renamed GraphQL client by its endpoint (`new r.fe({uri: ".../graphql"})`) and
reported a renamed tag's executable document with `tag_basis: shape`. A tag still NAMED `gql` /
`graphql` kept the name-convention path, which requires a transport recognized by name
(`ApolloClient`, `fetch` of a GraphQL body, ...): with only the renamed client in the file its
documents were dropped. Such a tag is now reported like a renamed tag (shape rule: strict executable
parse, helper and raw-array exclusions, same `tag_basis: shape`); with a name-recognized transport it
keeps `name_convention`, and without any transport it stays unreported (EP-07 / corpus policy).
"""

from __future__ import annotations

import pytest

from bundleInspector.storage.models import Confidence
from tests.fixtures.wpa_lane_support import analyze

_RENAMED_CLIENT = 'var u=new r.fe({uri:"https://graph.example.test/graphql",cache:new r.h4});'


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


@pytest.mark.parametrize(
    ("source", "operations"),
    [
        pytest.param(
            'var a,i=n(1),s=Object(i.gql)(a||(a=c(["query NamedOnly { viewer { id } }"])));' + _RENAMED_CLIENT,
            [("query NamedOnly", "compiled_tag", ("graphql", "query", "compiled-tag"))],
            id="compiled-gql-tag",
        ),
        pytest.param(
            'var r=n(8822),o=n(4087);let i;const s=(0,r.graphql)(i||(i=(0,o.Z)(["\\n  mutation Cancel($id: ID!) '
            '{\\n    cancel(id: $id) { ok }\\n  }\\n"])));' + _RENAMED_CLIENT,
            [("mutation Cancel", "compiled_tag", ("graphql", "mutation", "compiled-tag"))],
            id="compiled-graphql-tag",
        ),
        pytest.param(
            "var r=n(8822);const s=r.gql`query MemberGql { me { id } }`;" + _RENAMED_CLIENT,
            [("query MemberGql", "tagged_template", ("graphql", "query", "tagged-template"))],
            id="member-gql-tagged-template",
        ),
    ],
)
def test_a_named_tag_behind_a_renamed_client_is_reported_like_a_shape_tag(
    source: str, operations: list[tuple[str, str, tuple[str, ...]]],
) -> None:
    assert _operations(source) == [
        (value, Confidence.MEDIUM.value, "shape", origin, tags) for value, origin, tags in operations
    ]


def test_a_named_tag_with_a_name_recognized_transport_keeps_its_name_convention() -> None:
    source = (
        'var a,i=n(1),s=Object(i.gql)(a||(a=c(["query NamedKnown { viewer { id } }"])));'
        'var l=new ApolloClient({uri:"https://graph.example.test/graphql"});'
    )
    assert _operations(source) == [
        ("query NamedKnown", "medium", "name_convention", "compiled_gql_tag", ("graphql", "query", "compiled-tag")),
    ]


@pytest.mark.parametrize(
    "source",
    [
        # Corpus policy and EP-07: without any transport in the file a named document stays out.
        pytest.param('var a,i=n(3402),s=Object(i.gql)(a||(a=c(["query OrphanReport { report { id } }"])));t.ORPHAN=s;',
                     id="no-transport"),
        # The shape rule is strict: text that is not an executable document is not an operation.
        pytest.param('var a,i=n(1),s=Object(i.gql)(a||(a=c(["query Bad { viewer { id } ; }"])));' + _RENAMED_CLIENT,
                     id="not-executable"),
        # A raw array argument is the template-object helper's own call, never a tag call.
        pytest.param('var i=n(1),s=Object(i.gql)(["query RawArray { viewer { id } }"]);' + _RENAMED_CLIENT,
                     id="raw-array-argument"),
    ],
)
def test_the_shape_rule_keeps_its_exclusions_for_a_named_tag(source: str) -> None:
    assert _operations(source) == []
