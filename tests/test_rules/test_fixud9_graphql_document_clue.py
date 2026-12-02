"""FIX-UD9: an executable GraphQL document that no `graphql_operation` reports is a LOW Lane-C clue.

A document that a transport in the same file sends is a `graphql_operation` (the name, shape,
request-body and client rules). One that no rule reports used to vanish (FIX-R3A2 R3A2.4); it is
now a `graphql_document` clue - never an operation, never Lane A or B - tagged
`transport-not-in-file` when the file has no GraphQL transport and `transport-unattributed` when it
has one that no rule attributes the document to. Spellings: compiled tag calls (the template-object
shape), tagged templates under any tag name, and compiled document objects
(`{kind: "Document", ...}`). Exclusions: fragment-only documents, schema definitions, look-alike
text, the shorthand `{ ... }` under a tag not named `gql` / `graphql`, computed document objects,
proven-dead code, and documents already reported as an operation (same location or same text).
"""

from __future__ import annotations

from typing import Any

import pytest

from bundleInspector.classifier.risk_model import RiskClassifier, semantic_tier_rule
from bundleInspector.config import RuleConfig
from bundleInspector.core.completeness_semantics import finding_lane
from bundleInspector.core.finding_semantics import (
    FUZZABLE_PATH_VALUE_TYPES,
    GRAPHQL_DOCUMENT_VALUE_TYPES,
    HTTP_LOCATION_CLUE_VALUE_TYPES,
    finding_meaning,
)
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.reporter.dashboard_i18n import load_dashboard_catalogs
from bundleInspector.reporter.explain import BUILTIN_EXPLANATION_IDS, explanation_key
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.detectors import endpoints
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Category, Confidence, RiskTier, Severity
from tests.fixtures.wpa_lane_support import analyze

GRAPHQL = frozenset({"graphql_operation", "graphql_document"})
_CLIENT = (
    'import {ApolloClient} from "@apollo/client";'
    'const client=new ApolloClient({uri:"https://api.example.test/graphql"});\n'
)


def _document_object(name: str | None, *, operation: str = "query", selections: str = "") -> str:
    head = f'name:{{kind:"Name",value:"{name}"}},' if name else ""
    inner = selections or (
        '{kind:"Field",name:{kind:"Name",value:"viewer"},arguments:[],directives:[],'
        'selectionSet:{kind:"SelectionSet",selections:[{kind:"Field",name:{kind:"Name",value:"id"}}]}}'
    )
    return (
        f'{{kind:"Document",definitions:[{{kind:"OperationDefinition",operation:"{operation}",{head}'
        f'variableDefinitions:[],directives:[],selectionSet:{{kind:"SelectionSet",selections:[{inner}]}}}}],'
        'loc:{start:0,end:42}}'
    )


def _rows(source: str) -> list[tuple[str, str, int, int]]:
    results, _ = analyze(source)
    return sorted(
        (item.value_type, item.extracted_value, item.line, item.column)
        for item in results if item.value_type in GRAPHQL
    )


def _clues(source: str) -> list[Any]:
    results, _ = analyze(source)
    return [item for item in results if item.value_type == "graphql_document"]


# -------------------------------------------------------------------- spellings, no transport


@pytest.mark.parametrize(
    ("source", "signature", "source_kind", "basis", "spelling", "fields"),
    [
        (  # EP-07's compiled gql tag (Babel template object through a module member)
            'var a,i=n(3402);function c(e,t){return t||(t=e.slice(0)),e}'
            'var s=Object(i.gql)(a||(a=c(["\\n  query OrphanReport($id: ID!) {\\n    report(id: $id) {\\n'
            '      id\\n    }\\n  }\\n"])));t.ORPHAN=s;',
            "query OrphanReport", "compiled_gql_tag", "name_convention", "compiled-tag", ["report"],
        ),
        (  # `(0, i.gql)` sequence callee
            'var a,i=n(1),s=(0,i.gql)(a||(a=(0,o.Z)(["mutation Archive($x: ID!) { archive(id: $x) { ok } }"])));t.X=s;',
            "mutation Archive", "compiled_gql_tag", "name_convention", "compiled-tag", ["archive"],
        ),
        (  # the memoizing `_templateObject()` function form
            'function _templateObject(){const e=(0,o.Z)(["subscription Feed { feed { id } }"]);'
            "return _templateObject=function(){return e},e}var s=(0,i.gql)(_templateObject());t.X=s;",
            "subscription Feed", "compiled_gql_tag", "name_convention", "compiled-tag", ["feed"],
        ),
        (  # a renamed compiled tag
            'var r=n(8822),o=n(4087);let i;const s=(0,r.Ps)(i||(i=(0,o.Z)(["query Renamed { a { b } }"])));t.X=s;',
            "query Renamed", "compiled_tag", "shape", "compiled-tag", ["a"],
        ),
        (  # a renamed source-level tag
            "var r=n(8822);const s=r.ZP`query Template { item { id } }`;t.X=s;",
            "query Template", "tagged_template", "shape", "tagged-template", ["item"],
        ),
        (  # an anonymous operation with its keyword under a renamed tag
            "var s=r.ZP`query { viewer { id } }`;",
            "query {viewer}", "tagged_template", "shape", "tagged-template", ["viewer"],
        ),
        (  # the anonymous shorthand under a gql-named tag
            'var a,i=n(1),s=Object(i.gql)(a||(a=c(["{ viewer { id } }"])));t.X=s;',
            "query {viewer}", "compiled_gql_tag", "name_convention", "compiled-tag", ["viewer"],
        ),
        (  # a compiled document object
            "var e=" + _document_object("Compiled") + ";t.Q=e;",
            "query Compiled", "document_object", "document_object", "document-object", ["viewer"],
        ),
    ],
    ids=["ep07-compiled-gql", "sequence-gql", "template-object-function", "renamed-compiled",
         "renamed-template", "anonymous-keyword", "named-shorthand", "document-object"],
)
def test_a_document_no_transport_sends_is_a_low_lane_c_clue(
    source: str, signature: str, source_kind: str, basis: str, spelling: str, fields: list[str],
) -> None:
    (clue,) = _clues(source)
    assert [row[0] for row in _rows(source)] == ["graphql_document"]
    assert clue.extracted_value == signature
    assert clue.confidence is Confidence.LOW and clue.severity is Severity.INFO
    operation_type, _, name = signature.partition(" ")
    assert clue.tags == ["graphql", operation_type, "transport-not-in-file", spelling]
    assert clue.metadata == {
        "operation_type": operation_type,
        "operation_name": "" if name.startswith("{") else name,
        "fields": fields,
        "source": source_kind,
        "tag_basis": basis,
        "graphql_transport": "not_in_file",
        "evidence_lane": "lane_c",
    }
    assert clue.title.startswith("GraphQL document (no transport in this file): ")


def test_each_operation_of_a_document_is_one_clue_and_fragments_are_none() -> None:
    source = "var a=r.ZP`query One { a } mutation Two { b } fragment F on T { c }`;"
    assert [item.extracted_value for item in _clues(source)] == ["query One", "mutation Two"]


def test_a_document_object_reads_aliases_inline_fragments_and_spreads() -> None:
    selections = (
        '{"kind":"Field","alias":{"kind":"Name","value":"x"},"name":{"kind":"Name","value":"save"},'
        '"selectionSet":{"kind":"SelectionSet","selections":[{"kind":"InlineFragment",'
        '"typeCondition":{"kind":"NamedType","name":{"kind":"Name","value":"Ok"}},'
        '"selectionSet":{"kind":"SelectionSet","selections":[{"kind":"FragmentSpread",'
        '"name":{"kind":"Name","value":"F"}}]}}]}}'
    )
    node = parse_js("x=" + _document_object("Json", operation="mutation", selections=selections)).ast
    assert node is not None
    expression = node["body"][0]["expression"]["right"]
    text = endpoints.EndpointDetector()._graphql_document_object_text(expression)
    assert text == "mutation Json { x: save { ... on Ok { ...F } } }"
    assert endpoints._GraphQLExecutableDocument.operation_count(text) == 1


# ------------------------------------------------------------------------------- exclusions


@pytest.mark.parametrize(
    "source",
    [
        # Fragment-only documents.
        'var a,i=n(1),s=Object(i.gql)(a||(a=c(["fragment Parts on Item { id }"])));',
        'var o={kind:"Document",definitions:[{kind:"FragmentDefinition",name:{kind:"Name",value:"P"},'
        'typeCondition:{kind:"NamedType",name:{kind:"Name",value:"T"}},'
        'selectionSet:{kind:"SelectionSet",selections:[{kind:"Field",name:{kind:"Name",value:"id"}}]}}]};',
        # Schema definitions.
        "var s=r.ZP`type Query { item: Item }`;",
        "var s=gql`schema { query: Query }`;",
        "var s=r.ZP`extend type User { age: Int }`;",
        # Look-alike text.
        'var s=(0,r.Ps)(i||(i=(0,o.Z)(["query the server for { results }"])));',
        "var s=r.ZP`<b>{ name }</b>`;",
        # Brace languages: the shorthand alone needs a gql / graphql tag.
        "var s=css`{ color: red }`;",
        "var s=r.ZP`{ viewer { id } }`;",
        "var s=styled.div`\n  display: flex;\n  color: red;\n`;",
        # Documents that are no tag call, tagged template or document object.
        'const docs={query:"query Docs { title }"};',
        'const doc="query Plain { title }";',
        'var s=Object(i.gql)("query Str { a }");',
        'var s=Object(i.gql)(["query Raw { a }"]);',
        'var s=Object(i.gql)(["query Two { a { b } }"],extra);',
        # Document objects a library builds at runtime, or that are not static.
        'function q(s){return {kind:"Document",definitions:[{kind:"OperationDefinition",operation:"query",selectionSet:s}]}}',
        'var o={kind:"Document",definitions:[{kind:"OperationDefinition",operation:op,'
        'selectionSet:{kind:"SelectionSet",selections:[{kind:"Field",name:{kind:"Name",value:"a"}}]}}]};',
        'var o={kind:"Document",definitions:[{kind:"OperationDefinition",operation:"query",...rest,'
        'selectionSet:{kind:"SelectionSet",selections:[{kind:"Field",name:{kind:"Name",value:"a"}}]}}]};',
        'var o={kind:"Document",definitions:[]};',
        # Proven-dead code keeps every literal dead.
        "function f(){return 1;var s=r.ZP`query Dead { a }`;}f();",
        "if (false) { var o=" + _document_object("DeadObject") + "; }",
    ],
)
def test_exclusions_publish_no_graphql_row(source: str) -> None:
    assert _rows(source) == []


def test_a_document_object_beyond_its_bounds_is_not_read() -> None:
    detector = endpoints.EndpointDetector()
    nested = '{kind:"Field",name:{kind:"Name",value:"leaf"}}'
    for _ in range(endpoints._MAX_GRAPHQL_DOCUMENT_OBJECT_DEPTH + 2):
        nested = (
            '{kind:"Field",name:{kind:"Name",value:"f"},'
            f'selectionSet:{{kind:"SelectionSet",selections:[{nested}]}}}}'
        )
    deep = parse_js("x=" + _document_object("Deep", selections=nested)).ast
    assert deep is not None
    assert detector._graphql_document_object_text(deep["body"][0]["expression"]["right"]) is None
    wide = ",".join(
        f'{{kind:"Field",name:{{kind:"Name",value:"f{index}"}}}}'
        for index in range(endpoints._MAX_GRAPHQL_DOCUMENT_OBJECT_ITEMS + 1)
    )
    broad = parse_js("x=" + _document_object("Wide", selections=wide)).ast
    assert broad is not None
    assert detector._graphql_document_object_text(broad["body"][0]["expression"]["right"]) is None


# --------------------------------------------- no duplicate of an operation of the same document


@pytest.mark.parametrize(
    ("source", "rows"),
    [
        (  # a source-level tag the walk resolves is an operation even without a transport
            'import gql from "graphql-tag";export const Q=gql`query Resolved { me { id } }`;',
            [("graphql_operation", "query Resolved")],
        ),
        (  # a compiled gql tag that the file's client sends (name convention)
            _CLIENT + 'var a,i=n(1),s=Object(i.gql)(a||(a=c(["query Sent { a { b } }"])));client.query({query:s});',
            [("graphql_operation", "query Sent")],
        ),
        (  # a renamed tag in a file that sends to a /graphql endpoint (shape rule)
            "var s=r.ZP`query Shaped { a }`;var u=new r.fe({uri:\"https://graph.example.test/graphql\"});",
            [("graphql_operation", "query Shaped")],
        ),
        (  # a document object passed to a client call the walk verifies
            _CLIENT + "const DOC=" + _document_object("ObjectSent") + ";\nclient.query({query: DOC});",
            [("graphql_operation", "query ObjectSent")],
        ),
    ],
    ids=["resolved-source-tag", "compiled-sent", "shape-rule", "object-sent-by-client"],
)
def test_a_document_reported_as_an_operation_has_no_clue(source: str, rows: list[tuple[str, str]]) -> None:
    assert [(kind, value) for kind, value, _, _ in _rows(source)] == rows


def test_an_object_sent_by_a_verified_client_is_an_operation_of_the_client_call() -> None:
    source = _CLIENT + "const DOC=" + _document_object("ObjectSent") + ";\nclient.query({query: DOC});"
    results, _ = analyze(source)
    (operation,) = [item for item in results if item.value_type == "graphql_operation"]
    assert operation.metadata["source"] == "graphql_client"
    assert (operation.line, operation.column) == (3, 0)
    assert operation.metadata["fields"] == ["viewer"]


# -------------------------------------------------- a file with a transport: transport-unattributed


def test_a_document_object_the_files_transport_does_not_send_is_unattributed() -> None:
    source = _CLIENT + "const DOC=" + _document_object("Idle") + ";\nexport {DOC};"
    (clue,) = _clues(source)
    assert clue.extracted_value == "query Idle"
    assert clue.tags == ["graphql", "query", "transport-unattributed", "document-object"]
    assert clue.metadata["graphql_transport"] == "unattributed"
    assert clue.title == "GraphQL document (transport not attributed): query Idle"
    assert [row[0] for row in _rows(source)] == ["graphql_document"]


def test_only_an_operation_of_the_same_document_suppresses_the_clue() -> None:
    # The client sends `query Same { a { b } }`; another document named alike is not that operation.
    source = (
        _CLIENT + 'var a,i=n(1),s=Object(i.gql)(a||(a=c(["query Same { a { b } }"])));client.query({query:s});'
        "var t=r.ZP`query Same { other }`;var u=r.ZP`query   Same {  a {  b } }`;"
    )
    rows = _rows(source)
    assert [(kind, value) for kind, value, _, _ in rows] == [
        ("graphql_document", "query Same"), ("graphql_operation", "query Same"),
    ]
    (clue,) = _clues(source)
    assert clue.metadata["fields"] == ["other"] and clue.metadata["graphql_transport"] == "unattributed"


def test_the_same_document_twice_is_one_clue_and_two_documents_alike_are_two() -> None:
    assert [item.column for item in _clues("var a=r.ZP`query Twice { a }`;var b=r.ZP`query  Twice {  a }`;")] == [6]
    assert [(item.extracted_value, item.metadata["fields"]) for item in _clues(
        "var a=r.ZP`query Same { a }`;var b=r.ZP`query Same { b }`;"
    )] == [("query Same", ["a"]), ("query Same", ["b"])]


# ---------------------------------------------------------------------------- registration


def _clue_finding() -> Any:
    source = 'var a,i=n(1),s=Object(i.gql)(a||(a=c(["query Registered { a { b } }"])));t.X=s;'
    parsed = parse_js(source)
    assert parsed.ast is not None
    context = AnalysisContext(file_url="https://app.example.test/chunk.js", file_hash="h", source_content=source)
    engine = RuleEngine(RuleConfig(min_confidence="low"))
    engine.register_defaults()
    findings = engine.analyze(build_ir(parsed.ast, context.file_url, context.file_hash), context)
    (finding,) = [item for item in findings if item.value_type == "graphql_document"]
    return finding


def test_the_clue_is_a_syntax_string_clue_in_lane_c_and_no_path() -> None:
    finding = _clue_finding()
    assert finding.category == Category.ENDPOINT
    assert GRAPHQL_DOCUMENT_VALUE_TYPES == frozenset({"graphql_document"})
    meaning = finding_meaning(finding)
    assert (meaning.kind, meaning.basis, meaning.execution, meaning.security_impact, meaning.limitations) == (
        "string_clue", "syntax", "not_applicable", "not_assessed", (),
    )
    assert finding_lane(finding) == "lane_c" == finding.metadata["evidence_lane"]
    assert "graphql_document" not in FUZZABLE_PATH_VALUE_TYPES | HTTP_LOCATION_CLUE_VALUE_TYPES


def test_the_clue_has_an_explanation_and_en_ko_labels() -> None:
    finding = _clue_finding()
    assert "graphql_document" in BUILTIN_EXPLANATION_IDS
    assert explanation_key(finding) == "finding.explanation.graphql_document"
    catalogs = load_dashboard_catalogs()
    for locale in ("en", "ko"):
        catalog = catalogs[locale]
        assert catalog["finding.type.graphql_document"]
        for field in ("why", "impact", "fix"):
            assert catalog[f"finding.explanation.graphql_document.{field}"]


def test_the_clue_has_no_semantic_tier_and_stays_p3() -> None:
    finding = _clue_finding()
    assert semantic_tier_rule(finding) is None
    assert RiskClassifier().classify(finding).tier is RiskTier.P3


def test_a_threshold_that_hides_the_clue_counts_it_in_lane_c() -> None:
    source = 'var a,i=n(1),s=Object(i.gql)(a||(a=c(["query Hidden { a { b } }"])));t.X=s;'
    parsed = parse_js(source)
    assert parsed.ast is not None
    context = AnalysisContext(file_url="https://app.example.test/chunk.js", file_hash="h", source_content=source)
    engine = RuleEngine(RuleConfig(min_confidence="medium"))
    engine.register_defaults()
    findings = engine.analyze(build_ir(parsed.ast, context.file_url, context.file_hash), context)
    assert not [item for item in findings if item.value_type == "graphql_document"]
    (note,) = [
        event for event in context.metadata.get("analysis_incomplete", [])
        if isinstance(event, dict) and event.get("reason") == "confidence_threshold_filtered"
    ]
    assert note["filtered_by_lane"].get("lane_c", 0) >= 1
