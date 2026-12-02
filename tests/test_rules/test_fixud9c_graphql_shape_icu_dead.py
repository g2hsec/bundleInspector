"""FIX-UD9c: ICU MessageFormat and proven-dead templates are no renamed-tag shape operations.

FIX-R3A's shape rules read a template under a tag not named `gql` / `graphql` as a GraphQL operation
when the file has a GraphQL transport. Two of its residuals reported by FIX-UD9b are fixed:

* ICU MessageFormat. A complex argument (``{VAR_SELECT, select, male {He} other {They}}``, also
  `plural` and `selectordinal`) parses as non-CSS-like GraphQL shorthand because GraphQL ignores
  commas. A document of shorthand operations only in which an operation's raw text opens with that
  header (literal commas) is ICU, not GraphQL; under Angular's `$localize` global any shorthand-only
  document is. ICU simple arguments (``{count, number}``) stay readable as shorthand: ``{ event, date }``
  is the same text as real comma-separated GraphQL.
* Proven-dead code. A renamed tag's template that the walk proved unreachable is skipped with the clue
  path's own check: `_dead_endpoint_literal_locations` holds the tagged template's literal or the
  compiled call's first template string.

Unchanged: tags named `gql` / `graphql` (also their dead-code behaviour), request bodies, document
objects, keyword documents, the `graphql_document` clue (UD-9's keyword rule) and the withheld lift.
"""

from __future__ import annotations

import pytest

from bundleInspector.rules.detectors import endpoints
from tests.fixtures.wpa_lane_support import analyze

GRAPHQL = frozenset({"graphql_operation", "graphql_document"})
_APOLLO_COMPILED = 'var c=n(4570),v=new c.fe({uri:"https://api.example.test/graphql",cache:new c.h4});'
_URQL_COMPILED = 'var q=n(1185),v=(0,q.createClient)({url:"https://api.example.test/graphql"});'
_APOLLO_IMPORT = (
    'import {ApolloClient} from "@apollo/client";'
    'const client=new ApolloClient({uri:"https://api.example.test/graphql"});\n'
)
_TRANSPORTS = pytest.mark.parametrize(
    "transport", [_APOLLO_COMPILED, _URQL_COMPILED, _APOLLO_IMPORT],
    ids=["apollo-compiled", "urql-compiled", "apollo-import"],
)
# Angular's runtime post-processing call after every ICU message (two U+0275 characters, then
# `i18nPostprocess`).
_POSTPROCESS = "r." + chr(0x275) * 2 + "i18nPostprocess"


def _rows(source: str) -> list[tuple[str, str, str, str]]:
    results, _ = analyze(source)
    return sorted(
        (
            item.value_type, item.extracted_value, str((item.metadata or {}).get("source", "")),
            str((item.metadata or {}).get("graphql_transport", "")),
        )
        for item in results if item.value_type in GRAPHQL
    )


def _localize(message: str, variable: str = "VAR_SELECT") -> str:
    return f'let x;x=$localize`{message}`,x={_POSTPROCESS}(x,{{{variable}:"\\ufffd0\\ufffd"}});'


# ---------------------------------------------------------------------------------- recognizer


@pytest.mark.parametrize(
    ("text", "messages", "accepted"),
    [
        ("{VAR_SELECT, select, male {He} female {She} other {They}}", 1, 0),
        ("{count, plural, one {item} other {items}}", 1, 0),
        ("{place, selectordinal, one {first} other {later}}", 1, 0),
        ("{\n  count,\n  plural,\n  one {item}\n  other {items}\n}", 1, 0),
        ("{name} {count, plural, one {item} other {items}}", 1, 0),
        # Not the complex-argument header: other names, no literal commas, simple arguments.
        ("{ id, name }", 0, 1),
        ("{ viewer, me }", 0, 1),
        ("{ count select plural }", 0, 1),
        ("{count, number}", 0, 1),
        ("{ event, date }", 0, 1),
        # A keyword operation keeps the document, as before.
        ("query Q { a } {count, plural, one {item} other {items}}", 1, 2),
        # The header itself: a field literally named `select` second, comma-separated, reads as ICU.
        ("{ items, select, total }", 1, 0),
    ],
)
def test_the_recognizer_counts_icu_complex_arguments(text: str, messages: int, accepted: int) -> None:
    recognizer = endpoints._GraphQLExecutableDocument
    parser = recognizer(text)
    parser.document()
    assert parser.message_operations == messages
    assert recognizer.operation_count(text, declarations=False, messages=False) == accepted
    # Every other count is unchanged (FIX-UD9b's CSS predicate and UD-9's keyword rule included).
    assert recognizer.operation_count(text, declarations=False) == parser.operations
    assert recognizer.operation_count(text) == parser.operations


# ----------------------------------------------------------------- ICU beside a GraphQL transport

_ICU_TEMPLATES = [
    _localize("{VAR_SELECT, select, male {He} female {She} other {They}}"),
    _localize("{VAR_PLURAL, plural, one {one invoice} other {many invoices}}", "VAR_PLURAL"),
    "let x;x=$localize`{VAR_ORDINAL, selectordinal, one {first} other {later}}`;",
    "var s=r.ZP`{gender, select, female {her} male {his} other {their}}`;",
    'var b,s=(0,r.Ps)(b||(b=(0,o.Z)(["{count, plural, one {item} other {items}}"])));',
    "var s=r.ZP`{name} {count, plural, one {item} other {items}}`;",
    "var s=r.ZP`{\n  count,\n  plural,\n  one {item}\n  other {items}\n}`;",
]
_ICU_IDS = ["localize-select", "localize-plural", "localize-selectordinal", "renamed-select",
            "compiled-plural", "two-arguments", "multi-line"]


@_TRANSPORTS
@pytest.mark.parametrize("template", _ICU_TEMPLATES, ids=_ICU_IDS)
def test_an_icu_message_beside_a_graphql_transport_is_no_operation_and_no_clue(transport: str, template: str) -> None:
    assert _rows(transport + template) == []


@pytest.mark.parametrize("template", _ICU_TEMPLATES, ids=_ICU_IDS)
def test_an_icu_message_without_a_transport_stays_silent(template: str) -> None:
    assert _rows(template) == []


@_TRANSPORTS
@pytest.mark.parametrize(
    "template",
    ["let x;x=$localize`{name}`;", "let x;x=$localize`{VAR_COUNT, number}`;"],
    ids=["placeholder", "simple-argument"],
)
def test_shorthand_under_localize_is_no_operation(transport: str, template: str) -> None:
    # Angular's `$localize` global tags i18n messages: no shorthand under it is a document.
    assert _rows(transport + template) == []


def test_a_keyword_document_under_localize_is_unchanged() -> None:
    template = "let x;x=$localize`query Q { a }`;"
    assert _rows(_APOLLO_COMPILED + template) == [("graphql_operation", "query Q", "tagged_template", "")]
    assert _rows(template) == [("graphql_document", "query Q", "tagged_template", "not_in_file")]


# --------------------------------------------------------------------------------------- controls


@_TRANSPORTS
@pytest.mark.parametrize(
    ("template", "signature"),
    [
        ("var s=r.ZP`{ viewer { id } }`;", "query {viewer}"),
        ("var s=r.ZP`{ me }`;", "query {me}"),
        ("var s=r.ZP`{ users(first: 10) { id } }`;", "query {users}"),
        ("var s=r.ZP`{ id, name }`;", "query {id}"),
        ("var s=r.ZP`{ viewer, me }`;", "query {viewer}"),
        ("var s=r.ZP`{ count select plural }`;", "query {count}"),
        # ICU simple arguments are not rejected: the text is the same as comma-separated shorthand.
        ("var s=r.ZP`{ event, date }`;", "query {event}"),
        ("var s=r.ZP`{count, number}`;", "query {count}"),
    ],
    ids=["nested", "leaf", "arguments", "commas", "commas-two", "no-commas", "simple-argument-text",
         "simple-argument"],
)
def test_real_shorthand_beside_a_transport_stays_an_operation(transport: str, template: str, signature: str) -> None:
    assert _rows(transport + template) == [("graphql_operation", signature, "tagged_template", "")]


def test_a_keyword_document_beside_icu_text_stays_an_operation() -> None:
    source = (
        _APOLLO_COMPILED
        + "var k=r.ZP`query Cart { cart { id } }`,"
        + "s=r.ZP`{count, plural, one {item} other {items}}`;"
    )
    assert _rows(source) == [("graphql_operation", "query Cart", "tagged_template", "")]
    # A keyword operation and an ICU-looking shorthand operation in one document: accepted as before.
    mixed = _APOLLO_COMPILED + "var s=r.ZP`query Q { a } {count, plural, one {item} other {items}}`;"
    assert _rows(mixed) == [
        ("graphql_operation", "query Q", "tagged_template", ""),
        ("graphql_operation", "query {count}", "tagged_template", ""),
    ]


def test_a_gql_named_tag_and_a_request_body_keep_icu_text() -> None:
    assert _rows(_APOLLO_COMPILED + "var s=gql`{count, plural, one {item} other {items}}`;") == [
        ("graphql_operation", "query {count}", "gql_tag", ""),
    ]
    body = 'fetch("/graphql",{method:"POST",body:JSON.stringify({query:"{count, plural, one {a} other {b}}"})});'
    assert _rows(body) == [("graphql_operation", "query {count}", "query_property", "")]


# --------------------------------------------------------------------------------------- dead code

_DEAD_FORMS = {
    "after-return": lambda s: "function f(){return 1;" + s + "}f();",
    "after-bare-return": lambda s: "function f(){return;" + s + "}f();",
    "if-false": lambda s: "if (false) { " + s + " }",
    "if-not-one": lambda s: "var b;if(!1){" + s + "}",
    "after-throw": lambda s: 'function g(){throw new Error("x");' + s + "}g();",
}
_RENAMED = {
    "tagged": ("var s=r.ZP`query DeadTagged { a }`;", "query DeadTagged", "tagged_template"),
    "compiled": ('var b,s=(0,r.Ps)(b||(b=(0,o.Z)(["query DeadCompiled { a }"])));', "query DeadCompiled",
                 "compiled_tag"),
}


@_TRANSPORTS
@pytest.mark.parametrize("form", sorted(_DEAD_FORMS))
@pytest.mark.parametrize("spelling", sorted(_RENAMED))
def test_a_renamed_tag_in_proven_dead_code_is_no_operation(transport: str, form: str, spelling: str) -> None:
    template = _RENAMED[spelling][0]
    assert _rows(transport + _DEAD_FORMS[form](template)) == []


@_TRANSPORTS
@pytest.mark.parametrize("spelling", sorted(_RENAMED))
def test_the_same_template_in_live_code_stays_an_operation(transport: str, spelling: str) -> None:
    template, signature, source_kind = _RENAMED[spelling]
    assert _rows(transport + template) == [("graphql_operation", signature, source_kind, "")]


def test_dead_code_expressions_are_skipped_too() -> None:
    for dead in ("var s=!1&&r.ZP`query DeadAnd { a }`;", "var s=!1?r.ZP`query DeadTernary { a }`:null;",
                 'var b,s=0&&(0,r.Ps)(b||(b=(0,o.Z)(["query DeadZero { a }"])));'):
        assert _rows(_APOLLO_COMPILED + dead) == []


def test_the_gql_named_paths_keep_their_dead_code_behaviour() -> None:
    sending = _APOLLO_COMPILED + "v.query({query:Q});var a,Q=1;"
    # The walk never registers a source-level `gql` tag it proved unreachable ...
    assert _rows(_APOLLO_IMPORT + "function f(){return 1;var s=gql`query DeadSource { a }`}f();") == []
    # ... while the name convention of a compiled `gql` tag has no dead check (unchanged, reported).
    named = 'function f(){return 1;var s=Object(g.gql)(a||(a=(0,o.Z)(["query DeadNamed { a }"])))}f();'
    assert _rows(sending + named) == [("graphql_operation", "query DeadNamed", "compiled_gql_tag", "")]
    # A `gql` tag whose file has only an endpoint-known client follows the shape branch of a named
    # tag, which this package leaves unchanged as well.
    assert _rows(_APOLLO_COMPILED + "function f(){return 1;var s=gql`query DeadEndpoint { a }`}f();") == [
        ("graphql_operation", "query DeadEndpoint", "tagged_template", ""),
    ]


def test_the_template_object_helper_form_is_judged_by_its_strings_like_the_clue() -> None:
    # The memoizing `_templateObject()` helper holds the strings: a dead call to a live helper has no
    # dead literal, for the clue path and, aligned with it, for the shape rule (reported residual).
    helper = ('function _templateObject(){var d=_taggedTemplateLiteral(["query Helper { a }"]);'
              "_templateObject=function(){return d};return d}")
    dead_call = "function f(){return 1;var q=(0,r.Ps)(_templateObject())}f();"
    assert _rows(_APOLLO_COMPILED + helper + dead_call) == [
        ("graphql_operation", "query Helper", "compiled_tag", ""),
    ]
    assert _rows(helper + dead_call) == [("graphql_document", "query Helper", "compiled_tag", "not_in_file")]
