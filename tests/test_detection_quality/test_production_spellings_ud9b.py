"""Production-spelled acceptance for FIX-UD9b (the FIX-R3A shape-rule CSS regression).

A chunk with a GraphQL client also holds CSS-in-JS. Under a renamed or mangled tag, CSS declarations
parse as the anonymous GraphQL shorthand of aliased leaf fields (``(0,s.iv)`{ color: red }` ``), which
FIX-R3A's shape rules published as `graphql_operation` rows. The acceptance predicate for a tag not
named `gql` / `graphql`, in any spelling: a document with an operation keyword is accepted; shorthand
only is accepted unless it is CSS-declaration-like (every top-level selection of every shorthand
operation an aliased leaf field). Real shorthand documents beside the client stay operations.

Without a transport in the chunk, the `graphql_document` clue keeps UD-9's keyword rule under such
tags: ICU MessageFormat in Angular `$localize` templates parses as non-CSS-like shorthand too, so the
lift of that rule is withheld. Tags named `gql` / `graphql` are unchanged.

Fixtures live in ``tests/fixtures/production_spellings_ud9b``; every value in them is fake. The cases
run the in-process ``RuleEngine`` with the parser's path-derived language hint; the governance checks
of ``test_production_spellings_r3a.py`` are applied to this fixture directory.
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

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "production_spellings_ud9b"
GRAPHQL = frozenset({"graphql_operation", "graphql_document"})
REQUEST_LANES = frozenset({"api_endpoint", "websocket_url", "request_site_candidate"})


@cache
def _analyze(name: str) -> tuple[Finding, ...]:
    source = (FIXTURES / name).read_text(encoding="utf-8")
    parsed = parse_js(source, language_hint=language_hint_from_path(name))
    assert parsed.success and not parsed.partial and parsed.ast is not None
    context = AnalysisContext(file_url=f"https://shop.example.test/assets/{name}", file_hash=name,
                              source_content=source, is_first_party=True)
    engine = RuleEngine(RuleConfig(min_confidence="low"))
    engine.register_defaults()
    return tuple(engine.analyze(build_ir(parsed.ast, context.file_url, context.file_hash), context))


def _graphql(findings: tuple[Finding, ...]) -> set[tuple[str, str, str, str]]:
    return {
        (finding.value_type, finding.extracted_value, str((finding.metadata or {}).get("source", "")),
         str((finding.metadata or {}).get("graphql_transport", "")))
        for finding in findings if finding.value_type in GRAPHQL
    }


# ===================================================== CSS-in-JS beside a GraphQL client


def test_ud9b_css_in_js_beside_a_graphql_client_is_no_operation() -> None:
    findings = _analyze("storefront_styles_with_client.chunk.js")
    # The client known by its /graphql endpoint sends the renamed tags' real documents (the keyword
    # operation and the nested shorthand); the emotion `css` template and compiled call, the
    # styled-components `{ fontWeight: bold }` and the multi-line styled declarations are CSS.
    assert _graphql(findings) == {
        ("graphql_operation", "query CartItems", "compiled_tag", ""),
        ("graphql_operation", "query {viewer}", "compiled_tag", ""),
    }
    for finding in findings:
        if finding.value_type == "graphql_operation":
            assert finding.confidence.value == "medium"
            assert (finding.metadata or {})["tag_basis"] == "shape"


# ========================================================== a code-split chunk without transport


def test_ud9b_a_chunk_without_transport_keeps_the_keyword_rule_for_renamed_tags() -> None:
    findings = _analyze("storefront_shorthand_split.chunk.js")
    assert _graphql(findings) == {
        # A renamed tag's keyword operation and a gql-named tag's shorthand are clues, as before.
        ("graphql_document", "query Wishlist", "compiled_tag", "not_in_file"),
        ("graphql_document", "query {cart}", "compiled_gql_tag", "not_in_file"),
    }
    # Shorthand under a renamed tag (nested, unaliased leaf) and CSS-in-JS give nothing without a
    # transport, and a document is never a request.
    assert not [finding for finding in findings if finding.value_type in REQUEST_LANES]


# ============================================================ ICU messages in $localize templates


def test_ud9b_angular_icu_messages_are_not_graphql() -> None:
    # `$localize` ICU select / plural messages parse as non-CSS-like GraphQL shorthand; without a
    # transport in the chunk they stay silent (the reason the keyword rule is kept for clues).
    assert _graphql(_analyze("angular_i18n_messages.chunk.js")) == set()


# ================================================================================ fixture governance

# Fixture -> the test that exercises it.
EXERCISED = {
    "storefront_styles_with_client.chunk.js": "test_ud9b_css_in_js_beside_a_graphql_client_is_no_operation",
    "storefront_shorthand_split.chunk.js": "test_ud9b_a_chunk_without_transport_keeps_the_keyword_rule_for_renamed_tags",
    "angular_i18n_messages.chunk.js": "test_ud9b_angular_icu_messages_are_not_graphql",
}


def test_ud9b_every_fixture_is_exercised() -> None:
    assert sorted(path.name for path in FIXTURES.iterdir() if path.is_file()) == sorted(EXERCISED)
    module = sys.modules[__name__]
    for name, test in EXERCISED.items():
        function = getattr(module, test)
        marks = getattr(function, "pytestmark", [])
        parameters = repr([mark.args for mark in marks])
        assert name in inspect.getsource(function) or name in parameters, (name, test)


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
def test_ud9b_fixtures_parse_completely(hinted: bool) -> None:
    failures = []
    for path in sorted(FIXTURES.glob("*.js")):
        source = path.read_text(encoding="utf-8")
        parsed = parse_js(source, language_hint=language_hint_from_path(path.name)) if hinted else parse_js(source)
        if not parsed.success or parsed.partial or parsed.ast is None:
            failures.append((path.name, parsed.errors[:2]))
    assert not failures


def test_ud9b_fixture_files_are_admissible_to_the_reviewed_distribution() -> None:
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


def test_ud9b_fixtures_hold_fake_values_only() -> None:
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
