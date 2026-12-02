"""Production-spelled acceptance for FIX-UD9c (FIX-R3A shape-rule residuals: ICU messages, dead code).

An Angular chunk beside a GraphQL client holds i18n messages: `$localize` tagged templates whose ICU
complex arguments (`{VAR_SELECT, select, ...}`, `plural`, `selectordinal`) parse as anonymous GraphQL
shorthand, because GraphQL ignores commas. Under a tag not named `gql` / `graphql`, such a message is
ICU, not GraphQL, and under `$localize` no shorthand is a document; the chunk's real operations stay.
A renamed tag's template in code the walk proved unreachable is no operation either, judged by the
clue path's own dead-literal check; the name convention of a compiled `gql` tag is unchanged.

Fixtures live in ``tests/fixtures/production_spellings_ud9c``; every value in them is fake. The cases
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

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "production_spellings_ud9c"
GRAPHQL = frozenset({"graphql_operation", "graphql_document"})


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


def _graphql(findings: tuple[Finding, ...]) -> set[tuple[str, str, str]]:
    return {
        (finding.value_type, finding.extracted_value, str((finding.metadata or {}).get("source", "")))
        for finding in findings if finding.value_type in GRAPHQL
    }


# ==================================================== ICU messages beside a GraphQL client


def test_ud9c_icu_messages_beside_an_apollo_client_are_not_graphql() -> None:
    # The mangled Apollo client sends the renamed tag's keyword operation and nested shorthand; the
    # `$localize` select and plural messages are i18n text.
    assert _graphql(_analyze("admin_i18n_with_apollo.chunk.js")) == {
        ("graphql_operation", "query AdminUsers", "compiled_tag"),
        ("graphql_operation", "query {viewer}", "compiled_tag"),
    }


def test_ud9c_an_icu_message_beside_a_urql_client_leaves_the_keyword_document() -> None:
    # A keyword document beside ICU text stays an operation; the selectordinal message is no row.
    assert _graphql(_analyze("orders_i18n_with_urql.chunk.js")) == {
        ("graphql_operation", "query Orders", "tagged_template"),
    }


# ================================================================== proven-dead code beside a client


def test_ud9c_dead_renamed_templates_beside_a_client_are_no_operations() -> None:
    findings = _analyze("storefront_dead_code_with_client.chunk.js")
    assert _graphql(findings) == {
        # The live document the client sends.
        ("graphql_operation", "query HomeFeed", "compiled_tag"),
        # The compiled `gql` tag's name convention has no dead check (unchanged; reported residual).
        ("graphql_operation", "query LegacyNamed", "compiled_gql_tag"),
    }
    # The renamed compiled and tagged documents after `return!1` and inside `if(!1)` are gone.
    assert not {row[1] for row in _graphql(findings)} & {
        "query LegacyCart", "query LegacyWishlist", "mutation LegacyCheckout",
    }


# ================================================================================ fixture governance

# Fixture -> the test that exercises it.
EXERCISED = {
    "admin_i18n_with_apollo.chunk.js": "test_ud9c_icu_messages_beside_an_apollo_client_are_not_graphql",
    "orders_i18n_with_urql.chunk.js": "test_ud9c_an_icu_message_beside_a_urql_client_leaves_the_keyword_document",
    "storefront_dead_code_with_client.chunk.js": "test_ud9c_dead_renamed_templates_beside_a_client_are_no_operations",
}


def test_ud9c_every_fixture_is_exercised() -> None:
    assert sorted(path.name for path in FIXTURES.iterdir() if path.is_file()) == sorted(EXERCISED)
    module = sys.modules[__name__]
    for name, test in EXERCISED.items():
        function = getattr(module, test)
        marks = getattr(function, "pytestmark", [])
        parameters = repr([mark.args for mark in marks])
        assert name in inspect.getsource(function) or name in parameters, (name, test)


@pytest.mark.parametrize("hinted", [False, True], ids=["unhinted", "hinted"])
def test_ud9c_fixtures_parse_completely(hinted: bool) -> None:
    failures = []
    for path in sorted(FIXTURES.glob("*.js")):
        source = path.read_text(encoding="utf-8")
        parsed = parse_js(source, language_hint=language_hint_from_path(path.name)) if hinted else parse_js(source)
        if not parsed.success or parsed.partial or parsed.ast is None:
            failures.append((path.name, parsed.errors[:2]))
    assert not failures


def test_ud9c_fixture_files_are_admissible_to_the_reviewed_distribution() -> None:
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


def test_ud9c_fixtures_hold_fake_values_only() -> None:
    hosts = {
        match.group(1)
        for path in sorted(FIXTURES.glob("*.js"))
        for match in _URL_HOST.finditer(path.read_text(encoding="utf-8"))
    }
    # Every absolute URL points at a reserved test domain (RFC 6761 `.test`), and every file is ASCII.
    assert hosts and all(host == "localhost" or host.endswith(".test") for host in hosts), hosts
    assert all(path.read_bytes().isascii() for path in FIXTURES.glob("*.js"))
    # Nothing in them is a credential.
    secrets = [
        (path.name, finding.value_type, finding.extracted_value)
        for path in sorted(FIXTURES.glob("*.js"))
        for finding in _analyze(path.name)
        if finding.category.value == "secret"
    ]
    assert secrets == []
