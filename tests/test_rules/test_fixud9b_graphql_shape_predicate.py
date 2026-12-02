"""FIX-UD9b: CSS-declaration-like shorthand under a renamed tag is not a GraphQL document.

FIX-R3A's shape rules read a template under a tag not named `gql` / `graphql` whose text parses as an
executable GraphQL document as an operation when the file has a GraphQL transport. CSS-in-JS
declarations parse as the anonymous shorthand of aliased leaf fields (``a.ZP`{ color: red }` `` was
`graphql_operation` `query {red}`, medium). The acceptance predicate for such a tag, in any spelling:
a document with an operation keyword is accepted; a document of shorthand operations only is accepted
unless it is CSS-declaration-like - every top-level selection of every shorthand operation an aliased
leaf field (alias and name, no arguments, directives or selection set). Tags named `gql` / `graphql`
and request bodies are unchanged.

The `graphql_document` clue keeps UD-9's keyword rule under such tags: ICU MessageFormat in Angular
`$localize` templates also parses as non-CSS-like shorthand, so the lift of that rule is withheld.
"""

from __future__ import annotations

import pytest

from bundleInspector.rules.detectors import endpoints
from tests.fixtures.wpa_lane_support import analyze

GRAPHQL = frozenset({"graphql_operation", "graphql_document"})
_MANGLED_CLIENT = 'var u=new r.fe({uri:"https://graph.example.test/graphql",cache:new r.h4});'
_APOLLO_CLIENT = (
    'import {ApolloClient} from "@apollo/client";'
    'const client=new ApolloClient({uri:"https://api.example.test/graphql"});\n'
)
_TRANSPORTS = pytest.mark.parametrize(
    "transport", [_MANGLED_CLIENT, _APOLLO_CLIENT], ids=["endpoint-client", "apollo-import"],
)


def _rows(source: str) -> list[tuple[str, str, str, str]]:
    results, _ = analyze(source)
    return sorted(
        (
            item.value_type, item.extracted_value, str((item.metadata or {}).get("source", "")),
            str((item.metadata or {}).get("graphql_transport", "")),
        )
        for item in results if item.value_type in GRAPHQL
    )


# ---------------------------------------------------------------------------------- recognizer


@pytest.mark.parametrize(
    ("text", "operations", "keyword_operations", "declaration_operations", "accepted"),
    [
        # CSS-declaration-like: aliased leaves only.
        ("{ color: red }", 1, 0, 1, 0),
        ("{ color: red display: block }", 1, 0, 1, 0),
        ("{ fontWeight: bold }", 1, 0, 1, 0),
        ("{ color: red } { width: auto }", 2, 0, 2, 0),
        # Not CSS-like: an unaliased leaf, a nested selection set, arguments, a directive, a fragment
        # spread, an inline fragment, an aliased field with a selection set.
        ("{ me }", 1, 0, 0, 1),
        ("{ a: b c }", 1, 0, 0, 1),
        ("{ viewer { id } }", 1, 0, 0, 1),
        ("{ a: b(x: 1) }", 1, 0, 0, 1),
        ("{ a: b @include(if: true) }", 1, 0, 0, 1),
        ("{ ...F } fragment F on T { a: b }", 1, 0, 0, 1),
        ("{ ... on T { a: b } }", 1, 0, 0, 1),
        ("{ me: viewer { id } }", 1, 0, 0, 1),
        # One shorthand operation that is not CSS-like keeps the whole document.
        ("{ color: red } { viewer { id } }", 2, 0, 1, 2),
        # A keyword operation is accepted as before, also beside CSS-like shorthand.
        ("query Q { color: red }", 1, 1, 0, 1),
        ("query Q { a } { color: red }", 2, 1, 1, 2),
        # No operation.
        ("fragment F on T { a: b }", 0, 0, 0, 0),
    ],
)
def test_the_recognizer_counts_css_declaration_like_shorthand(
    text: str, operations: int, keyword_operations: int, declaration_operations: int, accepted: int,
) -> None:
    recognizer = endpoints._GraphQLExecutableDocument
    parser = recognizer(text)
    parser.document()
    assert (parser.operations, parser.keyword_operations, parser.declaration_operations) == (
        operations, keyword_operations, declaration_operations,
    )
    assert recognizer.operation_count(text, declarations=False) == accepted
    # The default count and UD-9's keyword rule are unchanged.
    assert recognizer.operation_count(text) == operations
    assert recognizer.operation_count(text, keyword=True) == (operations if keyword_operations else 0)


@pytest.mark.parametrize(
    "text", ["{ margin: 0 padding: 0 }", "\n  color: red;\n", "&:hover { color: blue; }", "{ color: red; }", ""],
)
def test_css_that_is_no_executable_document_counts_nothing(text: str) -> None:
    recognizer = endpoints._GraphQLExecutableDocument
    assert not recognizer.accepts(text)
    assert recognizer.operation_count(text, declarations=False) == 0


# ---------------------------------------------------------------- CSS-like shorthand: never GraphQL

_CSS_TEMPLATES = [
    "var k=a.ZP`{ color: red }`;",
    "var k=(0,s.iv)`{ color: red }`;",
    'var d,k=(0,s.iv)(d||(d=(0,z.Z)(["{ color: red }"])));',
    'var k=(0,s.iv)(["{ color: red }"]);',
    "var k=a.ZP`{ color: red display: block }`;",
    'var d,k=(0,s.iv)(d||(d=(0,z.Z)(["{ fontWeight: bold }"])));',
    "var k=a.ZP`{ color: red } { width: auto }`;",
    "var k=a.ZP`{ margin: 0 padding: 0 }`;",
]
_CSS_IDS = ["tagged", "sequence-tag", "compiled", "raw-array", "two-declarations", "compiled-camel-case",
            "two-operations", "numbers"]


@_TRANSPORTS
@pytest.mark.parametrize("css", _CSS_TEMPLATES, ids=_CSS_IDS)
def test_css_like_shorthand_beside_a_graphql_transport_is_no_operation_and_no_clue(transport: str, css: str) -> None:
    assert _rows(transport + css) == []


@pytest.mark.parametrize("css", _CSS_TEMPLATES, ids=_CSS_IDS)
def test_css_like_shorthand_without_a_transport_is_nothing(css: str) -> None:
    assert _rows(css) == []


@_TRANSPORTS
def test_css_like_shorthand_does_not_hide_the_files_real_operations(transport: str) -> None:
    source = (
        transport
        + "var k=a.ZP`{ color: red }`;"
        + 'var b,q=(0,r.Ps)(b||(b=(0,o.Z)(["query CartItems { cart { id } }"])));t.Q=q;'
    )
    assert _rows(source) == [("graphql_operation", "query CartItems", "compiled_tag", "")]


# ------------------------------------------------------------ shorthand that is not CSS-like


@_TRANSPORTS
@pytest.mark.parametrize(
    ("template", "signature", "source_kind"),
    [
        ("var s=r.Ps`{ viewer { id } }`;", "query {viewer}", "tagged_template"),
        ('var i,s=(0,r.Ps)(i||(i=(0,o.Z)(["{ viewer { id } }"])));', "query {viewer}", "compiled_tag"),
        ("var s=a.ZP`{ me }`;", "query {me}", "tagged_template"),
        ("var s=a.ZP`{ a: b c }`;", "query {b}", "tagged_template"),
        ("var s=a.ZP`{ users(first: 10) { id } }`;", "query {users}", "tagged_template"),
        ("var s=a.ZP`{ me: viewer { id } }`;", "query {viewer}", "tagged_template"),
    ],
    ids=["nested-tagged", "nested-compiled", "unaliased-leaf", "unaliased-beside-aliased", "arguments",
         "aliased-selection-set"],
)
def test_non_css_like_shorthand_beside_a_transport_stays_an_operation(
    transport: str, template: str, signature: str, source_kind: str,
) -> None:
    assert _rows(transport + template) == [("graphql_operation", signature, source_kind, "")]


@pytest.mark.parametrize(
    "template",
    [
        "var s=r.Ps`{ viewer { id } }`;",
        'var i,s=(0,r.Ps)(i||(i=(0,o.Z)(["{ viewer { id } }"])));',
        "var s=a.ZP`{ me }`;",
    ],
    ids=["nested-tagged", "nested-compiled", "unaliased-leaf"],
)
def test_shorthand_under_a_renamed_tag_without_a_transport_is_no_clue(template: str) -> None:
    # Decision 2's lift is withheld: without a transport to corroborate it, shorthand under a tag not
    # named `gql` / `graphql` keeps needing an operation keyword to be a clue (see the ICU test).
    assert _rows(template) == []


def test_an_icu_message_in_a_localize_template_is_no_graphql_document() -> None:
    text = "{VAR_SELECT, select, male {He} female {She} other {They}}"
    recognizer = endpoints._GraphQLExecutableDocument
    # It parses as non-CSS-like shorthand: the shape predicate alone would accept it ...
    assert recognizer.operation_count(text, declarations=False) == 1
    # ... so the clue keeps the keyword rule, and Angular's i18n message stays silent.
    assert recognizer.operation_count(text, keyword=True) == 0
    source = 'let i;i=$localize`' + text + '`,i=r.\u0275\u0275i18nPostprocess(i,{VAR_SELECT:"x"});'
    assert _rows(source) == []


# --------------------------------------------------------------------------- unchanged paths


def test_a_gql_named_tag_still_accepts_any_executable_document() -> None:
    compiled = 'var a,i=n(1),s=Object(i.gql)(a||(a=c(["{ color: red }"])));t.X=s;'
    # The name convention (a transport that sends GraphQL), the shape branch of a named tag (a client
    # known only by its endpoint) and the named clue keep their rules.
    assert _rows(_APOLLO_CLIENT + compiled) == [("graphql_operation", "query {red}", "compiled_gql_tag", "")]
    assert _rows(_MANGLED_CLIENT + compiled) == [("graphql_operation", "query {red}", "compiled_tag", "")]
    assert _rows(compiled) == [("graphql_document", "query {red}", "compiled_gql_tag", "not_in_file")]
    assert _rows('var a,i=n(1),s=Object(i.gql)(a||(a=c(["{ viewer { id } }"])));t.X=s;') == [
        ("graphql_document", "query {viewer}", "compiled_gql_tag", "not_in_file"),
    ]


def test_a_document_with_a_keyword_operation_is_accepted_as_before() -> None:
    template = "var s=a.ZP`query Cart { cart { id } } { color: red }`;"
    assert _rows(_MANGLED_CLIENT + template) == [
        ("graphql_operation", "query Cart", "tagged_template", ""),
        ("graphql_operation", "query {red}", "tagged_template", ""),
    ]
    assert _rows(template) == [
        ("graphql_document", "query Cart", "tagged_template", "not_in_file"),
        ("graphql_document", "query {red}", "tagged_template", "not_in_file"),
    ]


def test_a_request_body_document_is_unchanged() -> None:
    # The `query` member of a body a verified GraphQL transport sends is the evidence, whatever the
    # text looks like (reported by the walk's query-property path before the request-body rule).
    for source in (
        'fetch("/graphql",{method:"POST",body:JSON.stringify({query:"{ color: red }"})});',
        'const Q="{ color: red }";fetch("/graphql",{method:"POST",body:JSON.stringify({query:Q})});',
    ):
        assert _rows(source) == [("graphql_operation", "query {red}", "query_property", "")]


# ------------------------------------------------------------------------------------ dead code


@pytest.mark.parametrize(
    "dead",
    [
        "function f(){return 1;var s=r.ZP`{ color: red }`;}f();",
        "if (false) { var s=a.ZP`{ color: red display: block }`; }",
    ],
    ids=["after-return", "false-branch"],
)
def test_css_like_shorthand_in_dead_code_beside_a_transport_is_nothing(dead: str) -> None:
    assert _rows(_MANGLED_CLIENT + dead) == []


def test_shorthand_in_dead_code_without_a_transport_is_nothing() -> None:
    assert _rows("function f(){return 1;var s=r.Ps`{ viewer { id } }`;}f();") == []
    assert _rows("function f(){return 1;var s=r.Ps`query Dead { viewer { id } }`;}f();") == []
