"""Production-spelled acceptance for FIX-UD9 (option B of FIX-R3A2 item 4).

An executable GraphQL document that no rule reports as a `graphql_operation` - typically a document
in a code-split chunk whose transport lives in another chunk - is a LOW Lane-C `graphql_document`
clue: `transport-not-in-file` without a GraphQL transport in the file, `transport-unattributed` when
the file has one that no rule attributes the document to. It is never a `graphql_operation` and
never a request lane, so EP-07 and the corpus negative `graphql-unattached-document-negative` keep
holding. Exclusions: fragment-only documents, schema definitions, look-alike text, the `{ ... }`
shorthand under a tag not named `gql` / `graphql`, computed document objects.

Fixtures live in ``tests/fixtures/production_spellings_ud9``; every value in them is fake. The
cases run the in-process ``RuleEngine`` with the parser's path-derived language hint; the
governance checks of ``test_production_spellings_r3a.py`` are applied to this fixture directory.
"""

from __future__ import annotations

import inspect
import re
import sys
from functools import cache
from pathlib import Path

import pytest

from bundleInspector.config import RuleConfig
from bundleInspector.parser.ir_builder import build_ir
from bundleInspector.parser.js_parser import parse_js
from bundleInspector.parser.language import language_hint_from_path
from bundleInspector.rules.base import AnalysisContext
from bundleInspector.rules.engine import RuleEngine
from bundleInspector.storage.models import Finding
from scripts import verify_distribution_contents as distribution_verifier

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "production_spellings_ud9"
EP07_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "production_shapes" / "unattached_graphql_document.js"
GRAPHQL = frozenset({"graphql_operation", "graphql_document"})
REQUEST_LANES = frozenset({"api_endpoint", "websocket_url", "request_site_candidate"})


def _analyze_source(name: str, source: str) -> tuple[Finding, ...]:
    parsed = parse_js(source, language_hint=language_hint_from_path(name))
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext(file_url=f"https://shop.example.test/assets/{name}", file_hash=name,
                              source_content=source, is_first_party=True)
    engine = RuleEngine(RuleConfig(min_confidence="low"))
    engine.register_defaults()
    return tuple(engine.analyze(build_ir(parsed.ast, context.file_url, context.file_hash), context))


@cache
def _analyze(name: str) -> tuple[Finding, ...]:
    return _analyze_source(name, (FIXTURES / name).read_text(encoding="utf-8"))


def _graphql(findings: tuple[Finding, ...]) -> set[tuple[str, str, str, str]]:
    return {
        (finding.value_type, finding.extracted_value, str((finding.metadata or {}).get("source", "")),
         str((finding.metadata or {}).get("graphql_transport", "")))
        for finding in findings if finding.value_type in GRAPHQL
    }


def _assert_clue_contract(finding: Finding, transport: str) -> None:
    metadata = finding.metadata or {}
    assert finding.category.value == "endpoint"
    assert finding.confidence.value == "low" and finding.severity.value == "info"
    assert metadata["graphql_transport"] == transport
    assert metadata["evidence_lane"] == "lane_c"
    assert finding.tags[2] == {"not_in_file": "transport-not-in-file", "unattributed": "transport-unattributed"}[transport]
    assert finding.meaning.kind == "string_clue"
    assert finding.extracted_value == f"{metadata['operation_type']} {metadata['operation_name']}"


# ======================================================================= a chunk without transport


def test_ud9_documents_of_a_chunk_without_transport_are_clues() -> None:
    findings = _analyze("shop_documents_split.chunk.js")
    assert _graphql(findings) == {
        ("graphql_document", "query OrderHistory", "compiled_tag", "not_in_file"),
        ("graphql_document", "mutation CancelOrder", "compiled_gql_tag", "not_in_file"),
        ("graphql_document", "subscription OrderUpdates", "tagged_template", "not_in_file"),
        ("graphql_document", "query CustomerProfile", "document_object", "not_in_file"),
    }
    for finding in findings:
        if finding.value_type == "graphql_document":
            _assert_clue_contract(finding, "not_in_file")
    # The fragment, the emotion `css` template and the styled-components call stay out, and a
    # document is never a request.
    assert not [finding for finding in findings if finding.value_type in REQUEST_LANES]


def test_ud9_the_ep07_document_is_a_clue_and_still_no_operation() -> None:
    findings = _analyze_source(EP07_FIXTURE.name, EP07_FIXTURE.read_text(encoding="utf-8"))
    assert _graphql(findings) == {("graphql_document", "query OrphanReport", "compiled_gql_tag", "not_in_file")}


# ========================================================== a chunk with a transport: unattributed


def test_ud9_a_document_object_the_chunks_transport_does_not_send_is_unattributed() -> None:
    findings = _analyze("shop_client_unattributed.chunk.js")
    assert _graphql(findings) == {
        # The client recognized by its /graphql endpoint sends the renamed tag (shape rule) ...
        ("graphql_operation", "query CartItems", "compiled_tag", ""),
        # ... and the compiled object of that same document is no second row, while a document
        # object no rule attributes to the transport is a clue.
        ("graphql_document", "query StoreLocator", "document_object", "unattributed"),
    }
    (clue,) = [finding for finding in findings if finding.value_type == "graphql_document"]
    _assert_clue_contract(clue, "unattributed")
    assert clue.metadata["fields"] == ["stores"]


# ============================================================================ look-alike text


def test_ud9_lookalikes_publish_no_graphql_row() -> None:
    # Schema definitions, a fragment-only tag and object, prose with braces, CSS-in-JS, a renamed
    # tag's shorthand, plain document strings and objects, a runtime document builder.
    assert _graphql(_analyze("graphql_lookalikes.chunk.js")) == set()


# ================================================================================ fixture governance

# Fixture -> the test that exercises it.
EXERCISED = {
    "shop_documents_split.chunk.js": "test_ud9_documents_of_a_chunk_without_transport_are_clues",
    "shop_client_unattributed.chunk.js": "test_ud9_a_document_object_the_chunks_transport_does_not_send_is_unattributed",
    "graphql_lookalikes.chunk.js": "test_ud9_lookalikes_publish_no_graphql_row",
}


def test_ud9_every_fixture_is_exercised() -> None:
    assert sorted(path.name for path in FIXTURES.iterdir() if path.is_file()) == sorted(EXERCISED)
    module = sys.modules[__name__]
    for name, test in EXERCISED.items():
        function = getattr(module, test)
        marks = getattr(function, "pytestmark", [])
        parameters = repr([mark.args for mark in marks])
        assert name in inspect.getsource(function) or name in parameters, (name, test)


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
def test_ud9_fixtures_parse_completely(hinted: bool) -> None:
    failures = []
    for path in sorted(FIXTURES.glob("*.js")):
        source = path.read_text(encoding="utf-8")
        parsed = parse_js(source, language_hint=language_hint_from_path(path.name)) if hinted else parse_js(source)
        if not parsed.success or parsed.partial or parsed.ast is None:
            failures.append((path.name, parsed.errors[:2]))
    assert not failures


def test_ud9_fixture_files_are_admissible_to_the_reviewed_distribution() -> None:
    repository_root = FIXTURES.parents[2]
    rejected = []
    for path in sorted(item for item in FIXTURES.rglob("*") if item.is_file()):
        relative = path.relative_to(repository_root).as_posix()
        try:
            distribution_verifier._validate_archive_path(relative, "fixture")
            distribution_verifier._validate_payload_path(relative, "fixture")
        except distribution_verifier.DistributionVerificationError as error:
            rejected.append(str(error))
    assert not rejected


_URL_HOST = re.compile(r"(?:https?|wss?)://([^/\s\"'`?#]+)")


def test_ud9_fixtures_hold_fake_values_only() -> None:
    hosts = {
        match.group(1)
        for path in sorted(FIXTURES.glob("*.js"))
        for match in _URL_HOST.finditer(path.read_text(encoding="utf-8"))
    }
    # Every absolute URL points at a reserved test domain (RFC 6761 `.test`).
    assert hosts and all(host == "localhost" or host.endswith(".test") for host in hosts), hosts
    # Nothing in them is a credential.
    secrets = [
        (path.name, finding.value_type, finding.extracted_value)
        for path in sorted(FIXTURES.glob("*.js"))
        for finding in _analyze(path.name)
        if finding.category.value == "secret"
    ]
    assert secrets == []
